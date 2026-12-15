import hashlib
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import pandas as pd
import requests
from django.core.cache import cache
from django.db import transaction
from loguru import logger

from common.constants import EnvConstants, FortiSOARConstants, SSLConstants
from tenant.models import DUFortiSOARIncidentModel, DUFortiSOARTenants


class FortiSOARUnavailable(Exception):
    """FortiSOAR was not called, or the call failed, and it is now backed off."""


@dataclass
class AlertBatch:
    alerts: list
    complete: bool
    ascending: bool


class FortiSOAR:
    def __init__(self, ip_address: str, port: int, token: str):
        """
        Constructor for FortiSOAR class.

        :param ip_address: The IP address of the FortiSOAR.
        :param port: The port number of the FortiSOAR.
        :param token: The token to use when logging into the FortiSOAR.
        :raises ValueError: If either the token, ip_address or port are not set.
        """
        self.token = token
        self.ip_address = ip_address
        self.port = port
        if not self.token or not self.ip_address or not self.port:
            logger.error("FortiSOAR both token, ip_address and port are required")
            raise ValueError("FortiSOAR both token, ip_address and port are required")
        self.headers = {
            "Accept": "application/json",
            "Authorization": f"API-KEY {token}",
        }
        self.base_url = self._get_base_url()
        # self.headers = {"Accept": "application/json", "Authorization": token}

    def __enter__(self):
        """
        Enter the runtime context related to this object.

        This method logs the entry into the FortiSOAR context and
        prepares the object for use with a context manager (e.g., with statement).

        :return: Returns self after logging the entry.
        """

        logger.info("Logging into FortiSOAR")
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        logger.info("Logging out of FortiSOAR")

    def _get_base_url(self):
        """
        Returns the base URL of the FortiSOAR instance.

        If the port number of the FortiSOAR instance is not 80, it returns the base URL in the format
        https://{ip_address}:{port}. Otherwise, it returns the base URL in the format https://{ip_address}.

        :return: The base URL of the FortiSOAR instance.
        """
        if self.port != 80:
            return f"https://{self.ip_address}:{self.port}"
        return f"https://{self.ip_address}"

    def safe_parse_datetime(self, value):
        """
        Safely parses a datetime string into a datetime object.

        This method takes a value which is expected to be a valid datetime string and
        attempts to parse it into a datetime object. If the value is not a valid
        datetime string, it catches the exception and returns None.

        :param value: The value to parse, expected to be a valid datetime string.
        :return: A datetime object if the value is a valid datetime string, otherwise None.
        """
        try:
            dt = datetime.fromtimestamp(value)
            return dt.replace(microsecond=0).isoformat()
        except Exception:
            return None

    @staticmethod
    def parse_modify_date(value):
        """
        Parses a FortiSOAR ``modifyDate`` into a timezone-aware datetime.

        Not to be confused with ``safe_parse_datetime()``, which returns an
        ISO *string* for storage on the model. Comparing high-water marks needs
        real datetimes, and they must be timezone-aware to be comparable with
        the aware values Django returns from the database.

        ``modifyDate`` arrives as epoch seconds, but accepts an ISO string too
        so a change in the API's representation degrades to None rather than
        raising inside the pagination loop.
        """
        if value is None:
            return None
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (TypeError, ValueError, OSError, OverflowError):
            pass
        try:
            parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except (TypeError, ValueError):
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed

    def safe_parse_event_time(self, value):
        """
        Safely parses FortiSOAR eventTime values into a normalized string.

        Supports multiple input formats (12h/24h, optional seconds, optional AM/PM).
        Returns a string formatted as "%Y-%m-%d %H:%M:%S" or None if parsing fails.
        """
        if value in ("", " ", None):
            return None

        if isinstance(value, (int, float)):
            try:
                dt = datetime.fromtimestamp(value)
                return dt.replace(microsecond=0).strftime("%Y-%m-%d %H:%M:%S")
            except Exception:
                return None

        if isinstance(value, datetime):
            return value.replace(microsecond=0).strftime("%Y-%m-%d %H:%M:%S")

        if not isinstance(value, str):
            return None

        raw = value.strip()
        if not raw:
            return None

        candidates = [raw]
        parts = raw.split()
        if len(parts) >= 2 and parts[-1].upper() in ("AM", "PM"):
            candidates.append(" ".join(parts[:-1]))

        formats = [
            "%m/%d/%Y %I:%M %p",
            "%m/%d/%Y %I:%M:%S %p",
            "%m/%d/%Y %H:%M %p",
            "%m/%d/%Y %H:%M:%S %p",
            "%m/%d/%Y %H:%M",
            "%m/%d/%Y %H:%M:%S",
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%d %H:%M",
            "%Y-%m-%dT%H:%M:%S",
            "%Y-%m-%dT%H:%M:%S.%f",
        ]

        for candidate in candidates:
            for fmt in formats:
                try:
                    dt = datetime.strptime(candidate, fmt)
                    return dt.replace(microsecond=0).strftime("%Y-%m-%d %H:%M:%S")
                except ValueError:
                    continue

        return None

    def safe_parse_int(self, value):
        """
        Safely parses integer-like values into an int.

        Returns None for blank, whitespace-only, or invalid values.
        """
        if value in ("", " ", None):
            return None

        if isinstance(value, bool):
            return int(value)

        if isinstance(value, (int, float)):
            return int(value)

        if isinstance(value, str):
            value = value.strip()
            if not value:
                return None

        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    # --- Guarded transport -------------------------------------------------
    #
    # Every request to FortiSOAR goes through _request(). It refuses to call
    # while the host or key is backed off or the hourly budget is spent, and
    # backs off after any failure. Nothing else in this class may call
    # requests directly.

    def _host(self):
        return f"{self.ip_address}:{self.port}"

    def _key_fingerprint(self):
        return hashlib.sha256(str(self.token).encode("utf-8")).hexdigest()[:12]

    def _host_backoff_key(self):
        return f"forti_soar:backoff:host:{self._host()}"

    def _auth_backoff_key(self):
        return f"forti_soar:backoff:auth:{self._host()}:{self._key_fingerprint()}"

    def _failure_count_key(self):
        return f"forti_soar:failures:{self._host()}"

    def _budget_key(self):
        hour = datetime.now(timezone.utc).strftime("%Y%m%d%H")
        return f"forti_soar:budget:{self._host()}:{hour}"

    def blocked_reason(self):
        """Why calls are currently refused, or None if they are allowed."""
        for key, what in (
            (self._auth_backoff_key(), "the API key was rejected"),
            (self._host_backoff_key(), "FortiSOAR recently failed"),
        ):
            until = cache.get(key)
            if until:
                return f"{what}; backed off until {until}"
        return None

    def _back_off(self, reason, auth):
        if auth:
            key = self._auth_backoff_key()
            delay = FortiSOARConstants.AUTH_FAILURE_BACKOFF_SECONDS
        else:
            key = self._host_backoff_key()
            count_key = self._failure_count_key()
            cache.add(count_key, 0, timeout=24 * 60 * 60)
            failures = cache.incr(count_key)
            delay = min(
                FortiSOARConstants.FAILURE_BACKOFF_BASE_SECONDS * 2 ** (failures - 1),
                FortiSOARConstants.FAILURE_BACKOFF_MAX_SECONDS,
            )
        until = (datetime.now(timezone.utc) + timedelta(seconds=delay)).isoformat()
        cache.set(key, until, timeout=delay)
        logger.error(
            f"FortiSOAR {self._host()}: {reason}. No requests will be sent "
            f"{'with this API key ' if auth else ''}until {until}."
        )

    def _request(self, method, url, timeout=None, **kwargs):
        blocked = self.blocked_reason()
        if blocked:
            raise FortiSOARUnavailable(
                f"Not calling FortiSOAR {self._host()}: {blocked}"
            )

        budget_key = self._budget_key()
        cache.add(budget_key, 0, timeout=2 * 60 * 60)
        used = cache.incr(budget_key)
        if used > FortiSOARConstants.MAX_REQUESTS_PER_HOUR:
            raise FortiSOARUnavailable(
                f"Not calling FortiSOAR {self._host()}: the budget of "
                f"{FortiSOARConstants.MAX_REQUESTS_PER_HOUR} requests this hour is spent"
            )

        time.sleep(FortiSOARConstants.REQUEST_DELAY_SECONDS)

        kwargs.setdefault("headers", self.headers)
        kwargs.setdefault("verify", SSLConstants.VERIFY)
        if EnvConstants.LOCAL:
            kwargs.setdefault(
                "proxies",
                {"http": "http://127.0.0.1:8080", "https": "http://127.0.0.1:8080"},
            )
        try:
            response = requests.request(
                method,
                url,
                timeout=timeout or FortiSOARConstants.REQUEST_TIMEOUT,
                **kwargs,
            )
        except requests.RequestException as e:
            self._back_off(f"request failed ({type(e).__name__}: {e})", auth=False)
            raise FortiSOARUnavailable(f"FortiSOAR request failed: {e}") from e

        if response.status_code in (401, 403):
            self._back_off(f"HTTP {response.status_code} for {url}", auth=True)
            raise FortiSOARUnavailable(
                f"FortiSOAR rejected the API key (HTTP {response.status_code})"
            )
        if response.status_code != 200:
            self._back_off(f"HTTP {response.status_code} for {url}", auth=False)
            raise FortiSOARUnavailable(
                f"FortiSOAR returned HTTP {response.status_code} for {url}"
            )

        cache.delete(self._failure_count_key())
        return response

    def _get_tenants(self, timeout=None):
        """
        Fetches the list of tenants from FortiSOAR (one request).

        :raises FortiSOARUnavailable: if FortiSOAR is backed off, over budget
            or the request fails.
        """
        logger.info(f"FortiSOAR._get_tenants() from {self._host()}")
        endpoint = f"{self.base_url}/{FortiSOARConstants.TENANT_ENDPOINT}"
        return self._request("get", endpoint, timeout=timeout).json()

    def _get_alerts(self, tenant_name: str, modified_after, timeout=None):
        """
        Fetches one tenant's alerts modified after ``modified_after``, oldest
        first, in at most MAX_PAGES requests.

        Oldest-first means a run that stops early has collected a contiguous
        slice from the start of the window, so the high-water mark can move to
        the newest alert collected and the next run continues from there.

        :return: ``AlertBatch`` with the alerts, whether the window was
            collected completely, and whether the response really was
            oldest-first.
        :raises FortiSOARUnavailable: as for ``_request``.
        """
        endpoint = f"{self.base_url}/{FortiSOARConstants.ALERTS_QUERY_ENDPOINT}"
        limit = FortiSOARConstants.LIMIT
        body = {
            "logic": "AND",
            "filters": [
                {
                    "field": FortiSOARConstants.QUERY_TENANT_FIELD,
                    "operator": "eq",
                    "value": tenant_name,
                },
                {
                    "field": FortiSOARConstants.QUERY_MODIFIED_FIELD,
                    "operator": FortiSOARConstants.QUERY_GREATER_THAN,
                    "value": modified_after.isoformat(),
                },
            ],
            "sort": [
                {"field": FortiSOARConstants.QUERY_MODIFIED_FIELD, "direction": "ASC"}
            ],
        }
        logger.info(
            f"FortiSOAR._get_alerts() {tenant_name}: alerts modified after "
            f"{modified_after.isoformat()}"
        )

        alerts = []
        seen_ids = set()
        complete = False
        ascending = True
        previous = None
        pages = 0

        for page in range(1, FortiSOARConstants.MAX_PAGES + 1):
            pages = page
            response = self._request(
                "post",
                endpoint,
                params={"$limit": limit, "$page": page},
                json=body,
                timeout=timeout,
            )
            page_alerts = response.json().get("hydra:member", []) or []

            fresh = [a for a in page_alerts if a.get("id") not in seen_ids]
            if page_alerts and not fresh:
                # The same records again: FortiSOAR is not honouring $page.
                # Asking for further pages would return them forever.
                logger.warning(
                    f"FortiSOAR._get_alerts() {tenant_name}: page {page} repeats "
                    f"earlier records, so paging is not honoured. Stopping."
                )
                break
            for alert in fresh:
                seen_ids.add(alert.get("id"))
                current = self.parse_modify_date(alert.get("modifyDate"))
                if current is not None:
                    if previous is not None and current < previous:
                        ascending = False
                    previous = current
            alerts.extend(fresh)

            if len(page_alerts) < limit:
                complete = True
                break
        else:
            logger.warning(
                f"FortiSOAR._get_alerts() {tenant_name}: stopped at the "
                f"{FortiSOARConstants.MAX_PAGES}-page limit; the rest is "
                f"collected on later runs"
            )

        logger.info(
            f"FortiSOAR._get_alerts() {tenant_name}: {len(alerts)} alerts in "
            f"{pages} request(s), complete={complete}, ascending={ascending}"
        )
        return AlertBatch(alerts=alerts, complete=complete, ascending=ascending)

    def transform_tenants(self, data, integration_id):
        """
        Transforms the list of tenants from the FortiSOAR API response into a list of dictionaries.

        :param data: A dictionary containing the FortiSOAR API response.
        :param integration_id: The integration ID to be associated with the tenants.
        :return: A list of dictionaries containing the transformed tenant information.
        """
        tenants_data = data.get("hydra:member", [])

        if not tenants_data:
            logger.warning("No tenants found in FortiSOAR API response")
            return []

        df = pd.DataFrame(tenants_data)
        df = df[["id", "name"]]
        df.rename(columns={"id": "db_id"}, inplace=True)
        df = df[df["name"].str.lower() != "self"]
        df["integration_id"] = integration_id
        results = df.to_dict(orient="records")
        return results

    def transform_alerts(self, data, integration_id, forti_soar_tenant_id, name):
        """
        Transforms the list of alerts from the FortiSOAR API response into a list of dictionaries.

        :param data: A dictionary containing the FortiSOAR API response.
        :param integration_id: The integration ID to be associated with the alerts.
        :return: A list of dictionaries containing the transformed alert information.
        """

        alerts_data = data
        if not alerts_data:
            logger.warning("No alerts found in FortiSOAR API response")
            return []

        records = []
        for alert in alerts_data:
            # Handle iTSMSyncStatus with safe nested access
            itsm_sync_obj = alert.get("iTSMSyncStatus")
            itsmsyncstatus = itsm_sync_obj.get("itemValue") if itsm_sync_obj else None
            if itsmsyncstatus in ("", " ", None):
                itsmsyncstatus = None
            else:
                itsmsyncstatus = str(itsmsyncstatus).strip()

            incident_tta = self.safe_parse_datetime(alert.get("incidentTTA"))
            incident_ttn = self.safe_parse_datetime(alert.get("incidentTTN"))
            incident_ttdn = self.safe_parse_datetime(alert.get("incidentTTDN"))

            if incident_tta is None or incident_ttn is None or incident_ttdn is None:
                continue

            status_obj = alert.get("status")
            severity_obj = alert.get("severity")
            priority_obj = alert.get("incidentPriority")
            phase_obj = alert.get("incidentPhase")
            closing_user_obj = alert.get("sOCGroup")
            initial_notification_obj = alert.get("initialNotification")
            initial_notification_value = (
                initial_notification_obj.get("itemValue")
                if initial_notification_obj
                else None
            )
            event_time = alert.get("eventTime")
            owner_obj = alert.get("assignedTo")
            owner_fist_name = owner_obj.get("firstname") if owner_obj else None
            owner_last_name = owner_obj.get("lastname") if owner_obj else None

            if owner_fist_name and owner_last_name:
                owner = owner_fist_name + " " + owner_last_name
            elif owner_fist_name:
                owner = owner_fist_name
            elif owner_last_name:
                owner = owner_last_name
            else:
                owner = None

            priority_value = priority_obj.get("itemValue") if priority_obj else None
            priority_map = {
                "P1": "P1 Critical",
                "P2": "P2 High",
                "P3": "P3 Medium",
                "P4": "P4 Low",
            }
            mapped_priority = priority_map.get(priority_value, priority_value)

            record = DUFortiSOARIncidentModel(
                db_id=self.safe_parse_int(alert.get("id")),
                created=self.safe_parse_datetime(alert.get("createDate")),
                modified=self.safe_parse_datetime(alert.get("modifyDate")),
                account=name,
                name=alert.get("name"),
                status=status_obj.get("itemValue") if status_obj else None,
                # record["status_value"] = status_obj.get("orderIndex") if status_obj else None
                reason=alert.get("qradarCloseReason"),
                occured=self.safe_parse_event_time(event_time),
                closed=self.safe_parse_datetime(alert.get("resolveddate")),
                owner=owner,
                severity=severity_obj.get("orderIndex") if severity_obj else None,
                # record["severity_text"] = severity_obj.get("itemValue") if severity_obj else None
                tta_calculation=alert.get("tTACalculation"),
                incident_priority=mapped_priority,
                incident_phase=phase_obj.get("itemValue") if phase_obj else None,
                source_ips=alert.get("sourceIp"),
                incident_tta=incident_tta,
                incident_ttn=incident_ttn,
                incident_ttdn=incident_ttdn,
                closing_user_id=(
                    closing_user_obj.get("itemValue") if closing_user_obj else None
                ),
                initial_notification=(
                    True if initial_notification_value == "Yes" else None
                ),
                list_of_rules_offense=alert.get("listOfRulesOffense"),
                configuration_item=alert.get("logSourceName"),
                log_source_type=alert.get("logSourceType"),
                qradar_category=alert.get("qRadarCategory"),
                qradar_sub_category=alert.get("qRadarSubCategory"),
                itsm_sync_status=itsmsyncstatus,
                mitre_tactic=alert.get("mitreTactic"),
                mitre_technique=alert.get("mitreTechnique"),
                close_notes=alert.get("closureNotes"),
                integration_id=integration_id,
                forti_soar_tenant_id=forti_soar_tenant_id,
                analysis_notes=alert.get("analysisNotes"),
                offense_id=self.safe_parse_int(alert.get("offenseID")),
                ticket_id=self.safe_parse_int(alert.get("iTSMID")),
            )

            records.append(record)
        return records

    def _insert_tenants(self, accounts: dict):
        """
        Inserts or updates tenant records in the FortiSOARTenants table.

        :param accounts: A list of dictionaries containing tenant information.
        """
        start = time.time()
        logger.info(f"FortiSOAR._insert_accounts() started : {start}")
        records = [DUFortiSOARTenants(**item) for item in accounts]
        logger.info(f"Inserting the accounts records: {len(records)}")
        try:
            with transaction.atomic():
                DUFortiSOARTenants.objects.bulk_create(
                    records,
                    update_conflicts=True,
                    update_fields=["name"],
                    unique_fields=["db_id"],
                )
                logger.info(f"Inserted the accounts records: {len(records)}")
                logger.success(
                    f"FortiSOAR._insert_accounts() took: {time.time() - start} seconds"
                )
        except Exception as e:
            logger.error(f"An error occurred in FortiSOAR._insert_accounts(): {str(e)}")
            transaction.rollback()

    def _insert_alerts(self, records: list):
        """
        Inserts or updates incident records in the DUFortiSOARIncidentModel table.

        :param records: A list of DUFortiSOARIncidentModel instances to insert/update.
        """
        start = time.time()
        logger.info(f"FortiSOAR._insert_incidents() started : {start}")

        # Postgres rejects an ON CONFLICT DO UPDATE statement outright if two
        # rows in the same batch carry the same conflict key - it raises
        # CardinalityViolation ("cannot affect row a second time") and the whole
        # tenant's insert is lost after we have already paid for every page of
        # the fetch. Paginating a live table makes duplicates unavoidable: an
        # alert modified mid-sweep shifts between pages and is returned twice.
        # Keep the last occurrence of each key, which is the most recent copy.
        deduplicated = {}
        for record in records:
            deduplicated[(record.account, record.db_id, record.integration_id)] = record
        duplicates = len(records) - len(deduplicated)
        if duplicates:
            logger.info(
                f"FortiSOAR._insert_incidents() dropped {duplicates} duplicate "
                f"record(s) from the batch before insert"
            )
        records = list(deduplicated.values())

        logger.info(f"Inserting the incident records: {len(records)}")

        try:
            with transaction.atomic():
                DUFortiSOARIncidentModel.objects.bulk_create(
                    records,
                    update_conflicts=True,
                    update_fields=[
                        "created",
                        "modified",
                        "name",
                        "status",
                        "reason",
                        "occured",
                        "closed",
                        "sla",
                        "severity",
                        "investigated_id",
                        "closing_user_id",
                        "owner",
                        "playbook_id",
                        "incident_phase",
                        "incident_priority",
                        "incident_tta",
                        "incident_ttdn",
                        "incident_ttn",
                        "initial_notification",
                        "list_of_rules_offense",
                        "log_source_type",
                        "low_level_categories_events",
                        "source_ips",
                        "qradar_category",
                        "itsm_sync_status",
                        "qradar_sub_category",
                        "tta_calculation",
                        "integration",
                        "forti_soar_tenant",
                        "mitre_tactic",
                        "mitre_technique",
                        "configuration_item",
                        "close_notes",
                        "analysis_notes",
                        "offense_id",
                        "ticket_id",
                    ],
                    unique_fields=["account", "db_id", "integration"],
                )
                logger.info(f"Inserted the incident records: {len(records)}")
                logger.success(
                    f"FortiSOAR._insert_incidents() took: {time.time() - start} seconds"
                )
        except Exception as e:
            logger.error(
                f"An error occurred in FortiSOAR._insert_incidents(): {str(e)}"
            )
            transaction.rollback()
            raise Exception(
                f"An error occurred in FortiSOAR._insert_incidents(): {str(e)}"
            )

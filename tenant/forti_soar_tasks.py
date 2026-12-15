import time
import uuid
from datetime import datetime, timedelta, timezone

from celery import shared_task
from django.core.cache import cache
from django.db.models import F, Q
from loguru import logger

from common.constants import FortiSOARConstants
from common.modules.fortisoar import FortiSOAR, FortiSOARUnavailable
from integration.models import (CredentialTypes, IntegrationCredentials,
                                IntegrationTypes, SoarSubTypes)
from tenant.models import DUFortiSOARTenants

EXCLUDED_TENANTS = ("CDC-Mey-Test",)


def _sync_enabled(what):
    if not FortiSOARConstants.SYNC_ENABLED:
        logger.info(
            f"{what}: FortiSOAR sync is disabled (FORTISOAR_SYNC_ENABLED is not "
            f"true); not calling FortiSOAR"
        )
        return False
    return True


def _forti_soar_credentials():
    return IntegrationCredentials.objects.filter(
        integration__integration_type=IntegrationTypes.SOAR_INTEGRATION,
        integration__soar_subtype=SoarSubTypes.FORTI_SOAR,
        credential_type=CredentialTypes.API_KEY,
    ).select_related("integration")


@shared_task
def sync_forti_soar_tenants(token: str, ip_address: str, port, integration_id: int):
    logger.info("Running sync_forti_soar_tenants() task")
    start = time.time()
    try:
        with FortiSOAR(ip_address, port, token) as fsoar:
            data = fsoar._get_tenants()
            if not data.get("hydra:member"):
                return
            transformed_data = fsoar.transform_tenants(data, integration_id)
            if not transformed_data:
                return

            fsoar._insert_tenants(transformed_data)
            logger.info(f"Successfully synced {len(transformed_data)} tenants")
    except FortiSOARUnavailable as e:
        logger.warning(f"sync_forti_soar_tenants skipped: {e}")
    except Exception as e:
        logger.error(f"Error sync_forti_soar_tenants: {e}")

    logger.info(
        f"FortiSOARTenants.sync_forti_soar_tenants() task took {time.time() - start} seconds"
    )


@shared_task(
    soft_time_limit=FortiSOARConstants.TENANT_TASK_SOFT_TIME_LIMIT,
    time_limit=FortiSOARConstants.TENANT_TASK_TIME_LIMIT,
)
def sync_forti_soar_alert_for_tenant(
    forti_soar_tenant_id,
    forti_soar_tenant_name,
    ip_address,
    port,
    api_key,
    integration_id,
):
    if not _sync_enabled(f"Tenant {forti_soar_tenant_name}"):
        return
    if forti_soar_tenant_name in EXCLUDED_TENANTS:
        return

    # Owner token, so a run only ever releases its own lock. The lock outlives
    # the task's hard time limit, so it cannot expire under a run still in
    # progress either.
    lock_key = f"forti_soar_sync:{integration_id}:{forti_soar_tenant_id}"
    token = uuid.uuid4().hex
    if not cache.add(
        lock_key, token, timeout=FortiSOARConstants.TENANT_SYNC_LOCK_SECONDS
    ):
        logger.warning(
            f"Skipping tenant {forti_soar_tenant_name}: a previous run is still "
            f"in progress"
        )
        return

    try:
        with FortiSOAR(ip_address=ip_address, port=port, token=api_key) as fsoar:
            blocked = fsoar.blocked_reason()
            if blocked:
                logger.warning(f"Skipping tenant {forti_soar_tenant_name}: {blocked}")
                return

            modified_after = get_tenant_watermark(
                forti_soar_tenant_id=forti_soar_tenant_id,
                tenant_name=forti_soar_tenant_name,
            )
            batch = fsoar._get_alerts(
                tenant_name=forti_soar_tenant_name,
                modified_after=modified_after,
            )
            if batch.alerts:
                transformed_data = fsoar.transform_alerts(
                    data=batch.alerts,
                    integration_id=integration_id,
                    forti_soar_tenant_id=forti_soar_tenant_id,
                    name=forti_soar_tenant_name,
                )
                logger.info(
                    f"Transformed {len(transformed_data)} of {len(batch.alerts)} "
                    f"alerts for tenant {forti_soar_tenant_name}"
                )
                if transformed_data:
                    fsoar._insert_alerts(transformed_data)
            else:
                logger.info(
                    f"No new or changed alerts for tenant {forti_soar_tenant_name}"
                )

            record_tenant_watermark(
                forti_soar_tenant_id=forti_soar_tenant_id,
                tenant_name=forti_soar_tenant_name,
                batch=batch,
                parse=fsoar.parse_modify_date,
            )
    except FortiSOARUnavailable as e:
        # Already logged and backed off inside FortiSOAR._request. Not retried:
        # the next scheduled run tries again once the back-off has passed.
        logger.warning(f"Tenant {forti_soar_tenant_name} not synced: {e}")
    finally:
        if cache.get(lock_key) == token:
            cache.delete(lock_key)


def _catching_up_key(forti_soar_tenant_id):
    return f"forti_soar:catching_up:{forti_soar_tenant_id}"


def get_tenant_watermark(forti_soar_tenant_id, tenant_name):
    """
    The point in time after which this tenant's alerts are requested.

    The stored high-water mark, moved back by a short overlap so an alert
    changed while the previous run was in flight is not missed. The overlap is
    skipped while the tenant is still working through a backlog: there the
    mark is far behind the present, so nothing can be in flight around it, and
    re-reading the overlap could stop the backlog from ever moving forward.

    A tenant without a mark starts INITIAL_LOOKBACK_DAYS back, never from the
    beginning of its history.
    """
    newest = (
        DUFortiSOARTenants.objects.filter(id=forti_soar_tenant_id)
        .values_list("alerts_synced_until", flat=True)
        .first()
    )
    if newest is None:
        start = datetime.now(timezone.utc) - timedelta(
            days=FortiSOARConstants.INITIAL_LOOKBACK_DAYS
        )
        logger.info(
            f"Tenant {tenant_name} has no high-water mark; collecting from "
            f"{start.isoformat()}"
        )
        return start

    if cache.get(_catching_up_key(forti_soar_tenant_id)):
        return newest
    return newest - timedelta(minutes=FortiSOARConstants.WATERMARK_OVERLAP_MINUTES)


def record_tenant_watermark(forti_soar_tenant_id, tenant_name, batch, parse):
    """
    Move the tenant's high-water mark forward after a run.

    ``parse`` must yield timezone-aware datetimes. The mark is taken from what
    FortiSOAR returned, not from what was stored, because transform_alerts()
    discards most alerts. It only ever moves forward.

    - The whole window was collected: the mark becomes the newest alert seen.
    - The run stopped early but the response was oldest-first: what was
      collected is the start of the window, so the mark moves to just before
      the newest alert seen and the next run continues from there.
    - The run stopped early and the response was not oldest-first: there may
      be gaps, so the mark is not moved.
    """
    seen = [parse(alert.get("modifyDate")) for alert in batch.alerts]
    newest = max((value for value in seen if value is not None), default=None)
    if newest is None:
        return

    catching_up_key = _catching_up_key(forti_soar_tenant_id)
    if batch.complete:
        cache.delete(catching_up_key)
        mark = newest
    elif batch.ascending:
        # One second back, so alerts sharing the newest timestamp that did not
        # fit in this run are still above the mark next time.
        cache.set(catching_up_key, 1, timeout=24 * 60 * 60)
        mark = newest - timedelta(seconds=1)
    else:
        logger.error(
            f"Tenant {tenant_name}: run stopped early and FortiSOAR did not "
            f"return alerts oldest-first; leaving the high-water mark unchanged"
        )
        return

    updated = (
        DUFortiSOARTenants.objects.filter(id=forti_soar_tenant_id)
        .filter(Q(alerts_synced_until__lt=mark) | Q(alerts_synced_until__isnull=True))
        .update(alerts_synced_until=mark)
    )
    if updated:
        logger.info(f"Tenant {tenant_name} high-water mark now {mark.isoformat()}")
    elif not batch.complete:
        logger.warning(
            f"Tenant {tenant_name}: high-water mark did not advance although the "
            f"window was not fully collected; more than "
            f"{FortiSOARConstants.MAX_PAGES * FortiSOARConstants.LIMIT} alerts may "
            f"share one timestamp"
        )


@shared_task
def sync_forti_soar_alerts():
    if not _sync_enabled("sync_forti_soar_alerts"):
        return
    logger.info("Running sync_forti_soar_alerts() task")

    for credential in _forti_soar_credentials():
        try:
            fsoar = FortiSOAR(
                credential.ip_address, credential.port, credential.api_key
            )
        except ValueError:
            continue
        blocked = fsoar.blocked_reason()
        if blocked:
            logger.warning(
                f"Not dispatching FortiSOAR tenants for integration "
                f"{credential.integration_id}: {blocked}"
            )
            continue

        # Tenants belong to the integration, not to the credential row.
        # Least recently synced first, so when the hourly budget runs out it
        # is not always the same tenants that miss out.
        tenants = (
            DUFortiSOARTenants.objects.filter(integration_id=credential.integration_id)
            .exclude(name__in=EXCLUDED_TENANTS)
            .order_by(F("alerts_synced_until").asc(nulls_first=True))
        )
        for tenant in tenants:
            # Discarded rather than run late: if the worker is stopped or
            # behind, queued runs must not pile up and then all hit FortiSOAR
            # at once when it comes back.
            sync_forti_soar_alert_for_tenant.apply_async(
                kwargs={
                    "forti_soar_tenant_id": tenant.id,
                    "forti_soar_tenant_name": tenant.name,
                    "ip_address": credential.ip_address,
                    "port": credential.port,
                    "api_key": credential.api_key,
                    "integration_id": credential.integration_id,
                },
                expires=FortiSOARConstants.SYNC_INTERVAL_MINUTES * 60,
            )


@shared_task
def sync_forti_soar_data():
    if not _sync_enabled("sync_forti_soar_data"):
        return
    logger.info("Running sync_forti_soar_data() task")

    for credential in _forti_soar_credentials():
        # The tenant list rarely changes: refresh it at most hourly.
        if cache.add(
            f"forti_soar:tenants_refreshed:{credential.integration_id}",
            1,
            timeout=FortiSOARConstants.TENANT_REFRESH_SECONDS,
        ):
            sync_forti_soar_tenants(
                token=credential.api_key,
                ip_address=credential.ip_address,
                port=credential.port,
                integration_id=credential.integration_id,
            )

    # Once, after the loop: it already covers every credential.
    sync_forti_soar_alerts()

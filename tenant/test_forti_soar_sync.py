"""
Load-safety tests for the FortiSOAR sync (December 2026 incident).

FortiSOAR's HTTP API is mocked: these tests check how many requests the sync
is allowed to make, never whether FortiSOAR answers them correctly.
"""

import itertools
import time
from datetime import datetime, timedelta, timezone
from unittest import mock

import requests
from django.core.cache import cache
from django.db.models.signals import post_save
from django.test import TestCase, override_settings

import common.modules.fortisoar as fmod
import tenant.forti_soar_tasks as tasks
from common.constants import FortiSOARConstants as C
from common.modules.fortisoar import FortiSOAR, FortiSOARUnavailable
from integration.models import (
    CredentialTypes,
    Integration,
    IntegrationCredentials,
    IntegrationTypes,
    SoarSubTypes,
)
from integration.signals import trigger_integration_tasks
from tenant.models import DUFortiSOARTenants


class Resp:
    def __init__(self, status=200, body=None):
        self.status_code = status
        self._body = body if body is not None else {"hydra:member": []}

    def json(self):
        return self._body


def alerts(ids, start=1_765_000_000, step=60):
    return [{"id": i, "modifyDate": start + n * step} for n, i in enumerate(ids)]


def ttl(key):
    return cache._expire_info[cache.make_key(key)] - time.time()


def patched(*responses, side_effect=None):
    it = iter(responses)
    return mock.patch.object(
        fmod.requests, "request", side_effect=side_effect or (lambda *a, **k: next(it))
    )


FS = lambda key="k1": FortiSOAR("10.0.0.1", 443, key)  # noqa: E731
SINCE = datetime(2026, 12, 1, tzinfo=timezone.utc)


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
)
@mock.patch.object(C, "SYNC_ENABLED", True)
class FortiSOARLoadSafetyTests(TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        post_save.disconnect(trigger_integration_tasks, sender=IntegrationCredentials)

    @classmethod
    def tearDownClass(cls):
        post_save.connect(trigger_integration_tasks, sender=IntegrationCredentials)
        super().tearDownClass()

    def setUp(self):
        cache.clear()
        sleep = mock.patch.object(fmod.time, "sleep", lambda s: None)
        sleep.start()
        self.addCleanup(sleep.stop)

    def test_auth_failure_stops_all_calls_with_that_key_for_an_hour(self):
        with patched(Resp(401)) as req:
            fs = FS()
            try:
                fs._get_tenants()
                raise AssertionError("no exception")
            except FortiSOARUnavailable:
                pass
            try:
                fs._get_tenants()
                raise AssertionError("no exception")
            except FortiSOARUnavailable as e:
                assert "rejected" in str(e)
            assert req.call_count == 1, req.call_count
            assert 3590 < ttl(fs._auth_backoff_key()) <= 3600
        with patched(Resp(200, {"hydra:member": []})) as req:
            FS("other-key")._get_tenants()  # a different key is not blocked
            assert req.call_count == 1

    def test_server_errors_back_off_the_host_and_double(self):
        fs = FS()
        with patched(Resp(500), Resp(503)) as req:
            for expected in (900, 1800):
                try:
                    fs._get_tenants()
                    raise AssertionError("no exception")
                except FortiSOARUnavailable:
                    pass
                assert expected - 10 < ttl(fs._host_backoff_key()) <= expected, ttl(
                    fs._host_backoff_key()
                )
                assert FS(
                    "other-key"
                ).blocked_reason(), "host backoff must cover every key"
                cache.delete(fs._host_backoff_key())  # let the back-off pass
            assert req.call_count == 2
        with patched(Resp(200)):
            fs._get_tenants()
        assert cache.get(fs._failure_count_key()) is None, "success resets the doubling"

    def test_timeouts_back_off_too(self):
        fs = FS()
        with patched(side_effect=requests.Timeout("slow")) as req:
            for _ in range(3):
                try:
                    fs._get_tenants()
                except FortiSOARUnavailable:
                    pass
            assert req.call_count == 1, req.call_count

    def test_hourly_budget_is_a_hard_cap(self):
        with mock.patch.object(C, "MAX_REQUESTS_PER_HOUR", 3), patched(
            side_effect=lambda *a, **k: Resp(200)
        ) as req:
            fs = FS()
            for _ in range(3):
                fs._get_tenants()
            try:
                fs._get_tenants()
                raise AssertionError("no exception")
            except FortiSOARUnavailable as e:
                assert "budget" in str(e)
            assert req.call_count == 3

    def test_ignored_page_parameter_stops_after_one_repeat(self):
        page = Resp(200, {"hydra:member": alerts(range(C.LIMIT))})
        with patched(side_effect=lambda *a, **k: page) as req:
            batch = FS()._get_alerts("T", SINCE)
        assert req.call_count == 2, req.call_count
        assert len(batch.alerts) == C.LIMIT and not batch.complete

    def test_page_limit_is_enforced(self):
        counter = itertools.count()

        def full_page(*a, **k):
            n = next(counter)
            return Resp(
                200,
                {
                    "hydra:member": alerts(
                        range(n * C.LIMIT, (n + 1) * C.LIMIT),
                        start=1_765_000_000 + n * C.LIMIT * 60,
                    )
                },
            )

        with patched(side_effect=full_page) as req:
            batch = FS()._get_alerts("T", SINCE)
        assert req.call_count == C.MAX_PAGES
        assert len(batch.alerts) == C.MAX_PAGES * C.LIMIT
        assert batch.ascending and not batch.complete
        method, url = req.call_args.args
        body = req.call_args.kwargs["json"]
        assert method == "post" and url.endswith("/api/query/alerts")
        assert body["sort"][0]["direction"] == "ASC"
        assert {"field": "tenant__name", "operator": "eq", "value": "T"} in body[
            "filters"
        ]
        assert req.call_args.kwargs["timeout"] == 30

    def test_short_page_is_the_last_request(self):
        with patched(Resp(200, {"hydra:member": alerts([1, 2, 3])})) as req:
            batch = FS()._get_alerts("T", SINCE)
        assert req.call_count == 1 and batch.complete and len(batch.alerts) == 3

    def test_detects_responses_that_are_not_oldest_first(self):
        desc = list(reversed(alerts(range(C.LIMIT))))
        with patched(side_effect=lambda *a, **k: Resp(200, {"hydra:member": desc})):
            assert not FS()._get_alerts("T", SINCE).ascending

    @staticmethod
    def make_tenant(name="CDC-A", db_id=None, ip="10.0.0.1", key="k1"):
        integ = Integration.objects.create(
            integration_type=IntegrationTypes.SOAR_INTEGRATION,
            soar_subtype=SoarSubTypes.FORTI_SOAR,
            instance_name="fs",
        )
        cred, _ = IntegrationCredentials.objects.get_or_create(
            ip_address=ip,
            defaults=dict(
                integration=integ,
                port=443,
                api_key=key,
                credential_type=CredentialTypes.API_KEY,
            ),
        )
        t = DUFortiSOARTenants.objects.create(
            db_id=db_id or DUFortiSOARTenants.objects.count() + 100,
            name=name,
            integration=cred.integration,
        )
        kw = dict(
            forti_soar_tenant_id=t.id,
            forti_soar_tenant_name=t.name,
            ip_address=ip,
            port=443,
            api_key=key,
            integration_id=cred.integration_id,
        )
        return t, cred, kw

    def test_tenant_run_advances_mark_and_releases_lock(self):
        t, cred, kw = self.make_tenant()
        with patched(Resp(200, {"hydra:member": alerts([1, 2, 3])})) as req:
            tasks.sync_forti_soar_alert_for_tenant(**kw)
        assert req.call_count == 1
        t.refresh_from_db()
        assert t.alerts_synced_until == datetime.fromtimestamp(
            1_765_000_120, tz=timezone.utc
        ), t.alerts_synced_until
        assert cache.get(f"forti_soar_sync:{kw['integration_id']}:{t.id}") is None
        # next run asks from mark minus the 15 minute overlap
        w = tasks.get_tenant_watermark(t.id, t.name)
        assert w == t.alerts_synced_until - timedelta(minutes=15)

    def test_capped_run_continues_from_where_it_stopped(self):
        t, cred, kw = self.make_tenant()
        with mock.patch.object(C, "LIMIT", 2), mock.patch.object(C, "MAX_PAGES", 2):
            pages = iter([alerts([1, 2]), alerts([3, 4], start=1_765_000_120)])
            with patched(
                side_effect=lambda *a, **k: Resp(200, {"hydra:member": next(pages)})
            ) as req:
                tasks.sync_forti_soar_alert_for_tenant(**kw)
            assert req.call_count == 2
        t.refresh_from_db()
        newest = datetime.fromtimestamp(1_765_000_180, tz=timezone.utc)
        assert t.alerts_synced_until == newest - timedelta(
            seconds=1
        ), t.alerts_synced_until
        assert (
            tasks.get_tenant_watermark(t.id, t.name) == t.alerts_synced_until
        ), "no overlap while catching up"

    def test_no_mark_starts_seven_days_back_not_full_history(self):
        t, cred, kw = self.make_tenant()
        w = tasks.get_tenant_watermark(t.id, t.name)
        assert (
            abs((datetime.now(timezone.utc) - timedelta(days=7) - w).total_seconds())
            < 5
        )

    def test_running_tenant_is_skipped_and_its_lock_left_alone(self):
        t, cred, kw = self.make_tenant()
        key = f"forti_soar_sync:{kw['integration_id']}:{t.id}"
        cache.add(key, "someone-else")
        with patched(Resp(200)) as req:
            tasks.sync_forti_soar_alert_for_tenant(**kw)
        assert req.call_count == 0 and cache.get(key) == "someone-else"

    def test_failed_run_does_not_raise_or_move_mark(self):
        t, cred, kw = self.make_tenant()
        with patched(Resp(401)) as req:
            tasks.sync_forti_soar_alert_for_tenant(**kw)
            tasks.sync_forti_soar_alert_for_tenant(**kw)
        assert req.call_count == 1
        t.refresh_from_db()
        assert t.alerts_synced_until is None

    def test_kill_switch_stops_everything(self):
        t, cred, kw = self.make_tenant()
        with mock.patch.object(C, "SYNC_ENABLED", False), patched(
            Resp(200)
        ) as req, mock.patch.object(
            tasks.sync_forti_soar_alert_for_tenant, "apply_async"
        ) as dispatch:
            tasks.sync_forti_soar_data()
            tasks.sync_forti_soar_alerts()
            tasks.sync_forti_soar_alert_for_tenant(**kw)
        assert req.call_count == 0 and dispatch.call_count == 0

    def test_dispatch_expires_skips_excluded_and_blocked(self):
        t, cred, kw = self.make_tenant("CDC-A")
        self.make_tenant("CDC-Mey-Test")
        with mock.patch.object(
            tasks.sync_forti_soar_alert_for_tenant, "apply_async"
        ) as dispatch:
            tasks.sync_forti_soar_alerts()
            names = [
                c.kwargs["kwargs"]["forti_soar_tenant_name"]
                for c in dispatch.call_args_list
            ]
            assert "CDC-Mey-Test" not in names and "CDC-A" in names, names
            assert all(c.kwargs["expires"] == 15 * 60 for c in dispatch.call_args_list)
            dispatch.reset_mock()
            fs = FortiSOAR(cred.ip_address, cred.port, cred.api_key)
            cache.set(fs._auth_backoff_key(), "later", 60)
            tasks.sync_forti_soar_alerts()
            assert dispatch.call_count == 0

    def test_tenant_list_refreshed_at_most_hourly(self):
        self.make_tenant()
        with mock.patch.object(
            tasks, "sync_forti_soar_tenants"
        ) as refresh, mock.patch.object(tasks, "sync_forti_soar_alerts") as sweep:
            tasks.sync_forti_soar_data()
            tasks.sync_forti_soar_data()
        assert refresh.call_count == 1 and sweep.call_count == 2

    def test_beat_runs_every_15_minutes_and_expires(self):
        from sockportal__backend.celery import app

        entry = app.conf.beat_schedule["forti_soar_all_syc_tasks"]
        assert entry["schedule"]._orig_minute == "*/15"
        assert entry["options"]["expires"] == 14 * 60

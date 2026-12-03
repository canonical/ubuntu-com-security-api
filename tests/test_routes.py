import unittest
from sqlalchemy import event
from sqlalchemy.engine import Engine
from tests import BaseTestCase
from tests.fixtures import payloads
from tests.fixtures.models import make_cve, make_notice, make_release
from webapp.database import primary_engine
from collections import defaultdict
from datetime import datetime


class TestRoutes(BaseTestCase):
    def test_spec(self):
        response = self.client.get("/security/api/spec.json")

        assert response.status_code == 200

    def test_docs(self):
        response = self.client.get("/security/api/docs")

        assert response.status_code == 200

    def test_cves(self):
        """
        Check /security/cves.json returns a list with the expected CVE
        """

        response = self.client.get("/security/cves.json")

        assert response.status_code == 200
        assert len(response.json["cves"]) == 1
        assert response.json["cves"][0]["id"] == "CVE-1111-0001"

    def test_cve_not_exists(self):
        response = self.client.get("/security/cves/CVE-0000-0000.json")

        assert response.status_code == 404

    def test_cve(self):
        response = self.client.get(
            f"/security/cves/{self.models['cve'].id}.json"
        )

        assert response.status_code == 200
        assert (
            response.json["packages"][0]["name"]
            == list(self.models["cve"].packages)[0]
        )
        assert response.json["notices_ids"] == self.models["cve"].notices_ids

    def test_cve_accepts_cache_buster(self):
        # Uptime monitors add a random ?cb= value to get past the cache.
        url = f"/security/cves/{self.models['cve'].id}.json"
        plain = self.client.get(url)
        busted = self.client.get(f"{url}?cb=a1b2c3")

        assert busted.status_code == 200
        assert busted.json == plain.json

        # Other unknown parameters are still rejected.
        assert self.client.get(f"{url}?foo=1").status_code == 422

    def test_cve_packages_preserve_source_order(self):
        """
        Packages should be returned in the same order they were supplied in
        the source JSON (the "order of interest"), not alphabetically.
        """
        upsert_response = self.client.put(
            "/security/updates/cves.json",
            json=[payloads.cve_package_order],
        )
        assert upsert_response.status_code == 200

        response = self.client.get(
            f"/security/cves/{payloads.cve_package_order['id']}.json"
        )
        assert response.status_code == 200

        returned_names = [pkg["name"] for pkg in response.json["packages"]]
        expected_names = [
            pkg["name"] for pkg in payloads.cve_package_order["packages"]
        ]
        assert returned_names == expected_names

    def test_reimport_does_not_rewrite_status_rows(self):
        """
        Re-importing an unchanged CVE must not write to the status table.
        This guards against the per-row package_order write that used to
        rewrite every status row on every import (bulk upsert timeouts).
        """
        packages = [
            payloads._kernel_package(f"linux-pkg-{i:03d}") for i in range(60)
        ]
        cve = {
            "id": "CVE-9999-2000",
            "codename": "many_packages",
            "priority": "critical",
            "published": "2020-08-01 12:42:54",
            "status": "active",
            "packages": packages,
        }

        first = self.client.put("/security/updates/cves.json", json=[cve])
        assert first.status_code == 200

        statements = []

        def record(conn, cursor, statement, params, context, executemany):
            statements.append(statement)

        event.listen(primary_engine, "before_cursor_execute", record)
        try:
            second = self.client.put("/security/updates/cves.json", json=[cve])
        finally:
            event.remove(primary_engine, "before_cursor_execute", record)

        assert second.status_code == 200

        status_writes = [
            s
            for s in statements
            if "UPDATE status" in s or "INSERT INTO status" in s
        ]
        assert not status_writes, f"status writes: {len(status_writes)}"

    def test_changing_package_order_reorders_output(self):
        """
        Re-importing a CVE with a new package order updates the stored
        order and the serialized output.
        """
        base = {
            "id": "CVE-9999-2001",
            "codename": "reorder",
            "priority": "critical",
            "published": "2020-08-01 12:42:54",
            "status": "active",
            "packages": [
                payloads._kernel_package("linux"),
                payloads._kernel_package("linux-hwe"),
                payloads._kernel_package("linux-aws"),
            ],
        }
        first = self.client.put("/security/updates/cves.json", json=[base])
        assert first.status_code == 200

        response = self.client.get(f"/security/cves/{base['id']}.json")
        names = [pkg["name"] for pkg in response.json["packages"]]
        assert names == ["linux", "linux-hwe", "linux-aws"]

        reordered = dict(base)
        reordered["packages"] = [
            payloads._kernel_package("linux-aws"),
            payloads._kernel_package("linux"),
            payloads._kernel_package("linux-hwe"),
        ]
        second = self.client.put(
            "/security/updates/cves.json", json=[reordered]
        )
        assert second.status_code == 200

        response = self.client.get(f"/security/cves/{base['id']}.json")
        names = [pkg["name"] for pkg in response.json["packages"]]
        assert names == ["linux-aws", "linux", "linux-hwe"]

    def test_package_order_fallback_uses_status_package_order(self):
        """
        CVEs without ordered_packages (not yet re-imported) fall back to
        the legacy per-status package_order for sorting.
        """
        from webapp.models import CVE, Status

        cve = CVE(id="CVE-9999-2002")
        cve.ordered_packages = None
        cve.statuses = [
            Status(
                package_name="linux-aws",
                release_codename="testrelease",
                status="released",
                package_order=1,
            ),
            Status(
                package_name="linux",
                release_codename="testrelease",
                status="released",
                package_order=0,
            ),
        ]

        names = [pkg["name"] for pkg in cve.package_statuses]
        assert names == ["linux", "linux-aws"]

    def test_cves_query_no_500(self):
        response = self.client.get("/security/cves.json?q=firefox")

        assert response.status_code == 200

    def test_cves_query_by_exact_cve_id(self):
        target = make_cve("CVE-2026-1234")
        # Would match a substring search for the target ID
        longer_id = make_cve("CVE-2026-12345")
        mentions_target = make_cve(
            "CVE-2026-9999", description="Similar to CVE-2026-1234"
        )
        self.db.session.add_all([target, longer_id, mentions_target])
        self.db.session.commit()

        for q in ("CVE-2026-1234", "cve-2026-1234", "%20CVE-2026-1234%20"):
            response = self.client.get(f"/security/cves.json?q={q}")

            assert response.status_code == 200
            assert [c["id"] for c in response.json["cves"]] == [
                "CVE-2026-1234"
            ]
            assert response.json["total_results"] == 1

        # Anything short of a full CVE ID still uses the substring search
        for q in ("CVE-2026-123", "2026-123"):
            response = self.client.get(f"/security/cves.json?q={q}")
            ids = {c["id"] for c in response.json["cves"]}
            assert {"CVE-2026-1234", "CVE-2026-12345"} <= ids

    def test_cves_list_returns_notice_summaries_only(self):
        cve = make_cve("CVE-2026-4321")
        notice = make_notice("USN-9999-01", cves=[cve])
        self.db.session.add_all([cve, notice])
        self.db.session.commit()

        response = self.client.get("/security/cves.json?q=CVE-2026-4321")

        assert response.status_code == 200
        listed = response.json["cves"][0]
        assert listed["notices_ids"] == ["USN-9999-01"]
        assert set(listed["notices"][0]) == {
            "id",
            "title",
            "summary",
            "published",
            "is_hidden",
            "type",
        }

        # The single-CVE endpoint still carries the full notice
        detail = self.client.get("/security/cves/CVE-2026-4321.json").json
        assert "release_packages" in detail["notices"][0]
        assert "cves_ids" in detail["notices"][0]

    def test_cves_returns_200_for_non_existing_package_name(self):
        response = self.client.get("/security/cves.json?package=no-exist")

        assert response.status_code == 200
        assert "No CVEs with package" not in response.json.get("errors", [])

    def test_cves_package_filter_also_matches_status_by_exact_name(self):
        """
        The package substring is resolved to exact names, so the large
        status table can be filtered without a substring test per row.
        """
        statements = []

        def record(conn, cursor, statement, params, context, executemany):
            statements.append(statement)

        event.listen(Engine, "before_cursor_execute", record)
        try:
            response = self.client.get("/security/cves.json?package=STPACK")
            no_match = self.client.get("/security/cves.json?package=no-exist")
        finally:
            event.remove(Engine, "before_cursor_execute", record)

        assert response.status_code == 200
        assert [cve["id"] for cve in response.json["cves"]] == [
            self.models["cve"].id
        ]
        assert no_match.json["total_results"] == 0

        status_filters = [s for s in statements if "package_name ILIKE" in s]
        assert status_filters
        for statement in status_filters:
            assert "package_name IN" in statement

    def test_cves_returns_200_for_non_existing_version(self):
        response = self.client.get("/security/cves.json?version=no-exist")

        assert response.status_code == 200
        assert "Cannot find a release with codename" not in response.json.get(
            "errors", []
        )

    def test_cves_filtered_by_existing_version(self):
        # Add releases because the DB only
        # includes 1 release upon initialization
        add_release_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release
        )
        add_release2_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release2
        )
        add_release3_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release3
        )

        assert add_release_response.status_code == 200
        assert add_release2_response.status_code == 200
        assert add_release3_response.status_code == 200

        # Add cves with different statuses because the
        # DB only includes 1 cve upon initialization
        add_cves_response = self.client.put(
            "/security/updates/cves.json",
            json=[
                payloads.cve2,
                payloads.cve3,
                payloads.cve4,
                payloads.cve5,
                payloads.cve6,
                payloads.cve7,
                payloads.cve8,
            ],
        )
        assert add_cves_response.status_code == 200

        filtered_cves_response = self.client.get(
            "/security/cves.json?version=testrelease"
        )

        assert filtered_cves_response.status_code == 200
        assert filtered_cves_response.json["total_results"] == 5

    def text_cves_filtered_by_existing_status(self):
        # Add cves with different statuses because the
        # DB only includes 1 cve upon initialization
        add_cves_response = self.client.put(
            "/security/updates/cves.json",
            json=[
                payloads.cve2,
                payloads.cve3,
                payloads.cve4,
                payloads.cve5,
                payloads.cve6,
                payloads.cve7,
                payloads.cve8,
            ],
        )
        assert add_cves_response.status_code == 200

        filtered_cves_response = self.client.get(
            "/security/cves.json?status=released"
        )

        assert filtered_cves_response.status_code == 200
        assert filtered_cves_response.json["total_results"] == 6

    def test_cves_filtered_by_multiple_statuses(self):
        # Add releases because the DB only includes
        # 1 release upon initialization
        add_release_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release
        )
        add_release2_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release2
        )
        add_release3_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release3
        )

        assert add_release_response.status_code == 200
        assert add_release2_response.status_code == 200
        assert add_release3_response.status_code == 200

        # Add cves with different statuses because the
        # DB only includes 1 cve upon initialization
        add_cves_response = self.client.put(
            "/security/updates/cves.json",
            json=[
                payloads.cve2,
                payloads.cve3,
                payloads.cve4,
                payloads.cve5,
                payloads.cve6,
                payloads.cve7,
                payloads.cve8,
            ],
        )

        assert add_cves_response.status_code == 200

        filtered_cves_response = self.client.get(
            "/security/cves.json?status=needed&status=needs-triage"
        )

        assert filtered_cves_response.status_code == 200
        assert filtered_cves_response.json["total_results"] == 2

    def test_cves_filtered_by_multiple_versions(self):
        # Add releases because the DB only includes
        # 1 release upon initialization
        add_release_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release
        )
        add_release2_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release2
        )
        add_release3_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release3
        )

        assert add_release_response.status_code == 200
        assert add_release2_response.status_code == 200
        assert add_release3_response.status_code == 200

        # Add cves with different statuses because the
        # DB only includes 1 cve upon initialization
        add_cves_response = self.client.put(
            "/security/updates/cves.json",
            json=[
                payloads.cve2,
                payloads.cve3,
                payloads.cve4,
                payloads.cve5,
                payloads.cve6,
                payloads.cve7,
                payloads.cve8,
            ],
        )

        assert add_cves_response.status_code == 200

        filtered_cves_response = self.client.get(
            "/security/cves.json?version=testrelease3&version=testrelease2"
        )

        assert filtered_cves_response.status_code == 200
        assert filtered_cves_response.json["total_results"] == 3

    def test_cves_filtered_by_multiple_priorities(self):
        # Add releases because the DB only includes
        # 1 release upon initialization
        add_release_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release
        )
        add_release2_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release2
        )
        add_release3_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release3
        )

        assert add_release_response.status_code == 200
        assert add_release2_response.status_code == 200
        assert add_release3_response.status_code == 200

        # Add cves with different statuses because the
        # DB only includes 1 cve upon initialization
        add_cves_response = self.client.put(
            "/security/updates/cves.json",
            json=[
                payloads.cve2,
                payloads.cve3,
                payloads.cve4,
                payloads.cve5,
                payloads.cve6,
                payloads.cve7,
                payloads.cve8,
            ],
        )

        assert add_cves_response.status_code == 200
        filtered_cves_response = self.client.get(
            "/security/cves.json?priority=high&priority=medium"
        )

        assert filtered_cves_response.status_code == 200
        assert filtered_cves_response.json["total_results"] == 3

    def test_cves_filtered_by_status_and_version(self):
        # Add releases because the DB only includes
        # 1 release upon initialization
        add_release_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release
        )
        add_release2_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release2
        )
        add_release3_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release3
        )

        assert add_release_response.status_code == 200
        assert add_release2_response.status_code == 200
        assert add_release3_response.status_code == 200

        # Add cves with different statuses because the
        # DB only includes 1 cve upon initialization
        add_cves_response = self.client.put(
            "/security/updates/cves.json",
            json=[
                payloads.cve2,
                payloads.cve3,
                payloads.cve4,
                payloads.cve5,
                payloads.cve6,
                payloads.cve7,
                payloads.cve8,
            ],
        )

        assert add_cves_response.status_code == 200

        filtered_cves_response = self.client.get(
            "/security/cves.json?status=needs-triage&version=testrelease2"
        )

        assert filtered_cves_response.status_code == 200
        assert filtered_cves_response.json["total_results"] == 1

    def test_cves_filtered_by_version_and_priority(self):
        # Add releases because the DB only includes
        # 1 release upon initialization
        add_release_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release
        )
        add_release2_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release2
        )
        add_release3_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release3
        )

        assert add_release_response.status_code == 200
        assert add_release2_response.status_code == 200
        assert add_release3_response.status_code == 200

        # Add cves with different statuses because the
        # DB only includes 1 cve upon initialization
        add_cves_response = self.client.put(
            "/security/updates/cves.json",
            json=[
                payloads.cve2,
                payloads.cve3,
                payloads.cve4,
                payloads.cve5,
                payloads.cve6,
                payloads.cve7,
                payloads.cve8,
            ],
        )

        assert add_cves_response.status_code == 200

        filtered_cves_response = self.client.get(
            "/security/cves.json?version=testrelease&priority=medium"
        )

        assert filtered_cves_response.status_code == 200
        assert filtered_cves_response.json["total_results"] == 2

    def test_cves_filtered_by_priority_and_status(self):
        # Add releases because the DB only includes
        # 1 release upon initialization
        add_release_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release
        )
        add_release2_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release2
        )
        add_release3_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release3
        )

        assert add_release_response.status_code == 200
        assert add_release2_response.status_code == 200
        assert add_release3_response.status_code == 200

        # Add cves with different statuses because the
        # DB only includes 1 cve upon initialization
        add_cves_response = self.client.put(
            "/security/updates/cves.json",
            json=[
                payloads.cve2,
                payloads.cve3,
                payloads.cve4,
                payloads.cve5,
                payloads.cve6,
                payloads.cve7,
                payloads.cve8,
            ],
        )

        assert add_cves_response.status_code == 200

        filtered_cves_response = self.client.get(
            "/security/cves.json?status=released&priority=negligible"
        )

        assert filtered_cves_response.status_code == 200
        assert filtered_cves_response.json["total_results"] == 1

    def test_cves_filtered_by_version_and_package(self):
        # Add releases because the DB only includes
        # 1 release upon initialization
        add_release_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release
        )
        add_release2_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release2
        )
        add_release3_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release3
        )

        assert add_release_response.status_code == 200
        assert add_release2_response.status_code == 200
        assert add_release3_response.status_code == 200

        # Add cves with different statuses because the
        # DB only includes 1 cve upon initialization
        add_cves_response = self.client.put(
            "/security/updates/cves.json",
            json=[
                payloads.cve2,
                payloads.cve3,
                payloads.cve4,
                payloads.cve5,
                payloads.cve6,
                payloads.cve7,
                payloads.cve8,
            ],
        )

        assert add_cves_response.status_code == 200

        filtered_cves_response = self.client.get(
            "/security/cves.json?package=sql&version=testrelease"
        )

        assert filtered_cves_response.status_code == 200
        assert filtered_cves_response.json["total_results"] == 2

    def test_cves_filtered_by_package_and_status(self):
        # Add releases because the DB only includes
        # 1 release upon initialization
        add_release_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release
        )
        add_release2_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release2
        )
        add_release3_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release3
        )

        assert add_release_response.status_code == 200
        assert add_release2_response.status_code == 200
        assert add_release3_response.status_code == 200

        # Add cves with different statuses because the
        # DB only includes 1 cve upon initialization
        add_cves_response = self.client.put(
            "/security/updates/cves.json",
            json=[
                payloads.cve2,
                payloads.cve3,
                payloads.cve4,
                payloads.cve5,
                payloads.cve6,
                payloads.cve7,
                payloads.cve8,
            ],
        )

        assert add_cves_response.status_code == 200

        filtered_cves_response = self.client.get(
            "/security/cves.json?package=mysql&status=released"
        )

        assert filtered_cves_response.status_code == 200
        assert filtered_cves_response.json["total_results"] == 1

    def test_cves_filtered_by_multiple_statuses_and_versions(self):
        # Add releases because the DB only includes
        # 1 release upon initialization
        add_release_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release
        )
        add_release2_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release2
        )
        add_release3_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release3
        )

        assert add_release_response.status_code == 200
        assert add_release2_response.status_code == 200
        assert add_release3_response.status_code == 200

        # Add cves with different statuses because the
        # DB only includes 1 cve upon initialization
        add_cves_response = self.client.put(
            "/security/updates/cves.json",
            json=[
                payloads.cve2,
                payloads.cve3,
                payloads.cve4,
                payloads.cve5,
                payloads.cve6,
                payloads.cve7,
                payloads.cve8,
            ],
        )

        assert add_cves_response.status_code == 200

        # Formated so as to comply with line length
        base_url = "/security/cves.json?"
        params = "status=needs-triage&version=testrelease2&status=released"
        filtered_cves_response = self.client.get(f"{base_url}{params}")

        assert filtered_cves_response.status_code == 200
        assert filtered_cves_response.json["total_results"] == 2

    def test_cves_filtered_by_status_version_and_package(self):
        # Add releases because the DB only includes
        # 1 release upon initialization
        add_release_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release
        )
        add_release2_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release2
        )
        add_release3_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release3
        )

        assert add_release_response.status_code == 200
        assert add_release2_response.status_code == 200
        assert add_release3_response.status_code == 200

        # Add cves with different statuses because the
        # DB only includes 1 cve upon initialization
        add_cves_response = self.client.put(
            "/security/updates/cves.json",
            json=[
                payloads.cve2,
                payloads.cve3,
                payloads.cve4,
                payloads.cve5,
                payloads.cve6,
                payloads.cve7,
                payloads.cve8,
            ],
        )

        assert add_cves_response.status_code == 200

        base_url = "/security/cves.json?"
        params = "status=released&package=test_package_3&version=testrelease"
        filtered_cves_response = self.client.get(f"{base_url}{params}")

        assert filtered_cves_response.status_code == 200
        assert filtered_cves_response.json["total_results"] == 1

    def test_cves_filtered_by_empty_status(self):
        # Add releases because the DB only includes
        # 1 release upon initialization
        add_release_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release
        )
        add_release2_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release2
        )
        add_release3_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release3
        )

        assert add_release_response.status_code == 200
        assert add_release2_response.status_code == 200
        assert add_release3_response.status_code == 200

        # Add cves with different statuses because the
        # DB only includes 1 cve upon initialization
        add_cves_response = self.client.put(
            "/security/updates/cves.json",
            json=[
                payloads.cve2,
                payloads.cve3,
                payloads.cve4,
                payloads.cve5,
                payloads.cve6,
                payloads.cve7,
                payloads.cve8,
            ],
        )

        assert add_cves_response.status_code == 200

        filtered_cves_response_1 = self.client.get(
            "/security/cves.json?package=mysql&version=testrelease&status="
        )

        filtered_cves_response_2 = self.client.get(
            "/security/cves.json?version=testrelease&status=&status="
        )

        assert filtered_cves_response_1.status_code == 200
        assert filtered_cves_response_1.json["total_results"] == 1

        assert filtered_cves_response_2.status_code == 200
        assert filtered_cves_response_2.json["total_results"] == 5

    def test_cves_returns_422_for_non_existing_package_status(self):
        response = self.client.get("/security/cves.json?status=no-exist")

        assert response.status_code == 422
        assert "Cannot find a status" in response.json["errors"]

    def test_cve_updated_at_column(self):
        """
        Tests that updated_at is created automatically when a new CVE is added
        and that it is changed on update.
        """

        # Create and add new CVE
        cve_payload = payloads.cve1.copy()

        add_cve_response = self.client.put(
            "/security/updates/cves.json",
            json=[cve_payload],
        )

        assert add_cve_response.status_code == 200

        cve = self.client.get(f"/security/cves/{cve_payload['id']}.json").json

        # Check that value exists and is populated
        assert cve["updated_at"] is not None

        # Pass an update to the CVE
        update_cve_response = self.client.put(
            "/security/updates/cves.json",
            json=[{"id": "CVE-9999-0001", "codename": "new_codename"}],
        )

        assert update_cve_response.status_code == 200

        updated_cve = self.client.get(
            f"/security/cves/{cve_payload['id']}.json"
        ).json

        # Check that field value is updated on update
        assert updated_cve["updated_at"]

    def test_cve_updated_at_column_unchaged_data(self):
        """
        Tests that update_at is unchaged if no changes
        were passed in the payload.
        """

        # Create and add new CVE
        cve_payload = payloads.cve1.copy()

        add_cve_response = self.client.put(
            "/security/updates/cves.json",
            json=[cve_payload],
        )

        assert add_cve_response.status_code == 200

        cve = self.client.get(f"/security/cves/{cve_payload['id']}.json").json

        # Pass an update to the CVE
        update_cve_response = self.client.put(
            "/security/updates/cves.json",
            json=[cve_payload],
        )

        assert update_cve_response.status_code == 200

        updated_cve = self.client.get(
            f"/security/cves/{cve_payload['id']}.json"
        ).json

        old_updated_at = cve["updated_at"]
        new_updated_at = updated_cve["updated_at"]

        # Check that field value did not change
        assert old_updated_at == new_updated_at

    def test_cve_updated_at_column_populated_value(self):
        """
        Tests that 422 is returned when trying update field directly.
        """
        # Create and add new CVE
        cve_payload = payloads.cve1.copy()

        add_cve_response = self.client.put(
            "/security/updates/cves.json",
            json=[cve_payload],
        )

        assert add_cve_response.status_code == 200

        # Try to update updated_at field
        update_cve_response = self.client.put(
            "/security/updates/cves.json",
            json=[{"updated_at": "2023-03-26T13:59:23.966558+00:00"}],
        )

        assert update_cve_response.status_code == 422

    def test_cve_group_by_functionality(self):
        """
        Tests that CVEs are correctly grouped by priority
        and ordered by publish date.
        """
        # Check that there is one CVE in the db with an active status
        # and a critical priority
        initial_cves = self.client.get("/security/cves.json")

        assert initial_cves.status_code == 200
        assert initial_cves.json["cves"][0]["priority"] == "critical"

        # Add releases because the DB only includes
        # 1 release upon initialization
        add_release_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release
        )
        add_release2_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release2
        )
        add_release3_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release3
        )

        assert add_release_response.status_code == 200
        assert add_release2_response.status_code == 200
        assert add_release3_response.status_code == 200

        # Add CVEs of varying priority, including one without
        # a status field (cve1)
        add_cves_response = self.client.put(
            "/security/updates/cves.json",
            json=[
                payloads.cve1,
                payloads.cve2,
                payloads.cve3,
                payloads.cve4,
                payloads.cve5,
                payloads.cve6,
            ],
        )

        assert add_cves_response.status_code == 200

        grouped_cves = self.client.get(
            "/security/cves.json?group_by=priority"
        ).json

        PRIORITY_ORDER = {
            "critical": 5,
            "high": 4,
            "medium": 3,
            "low": 2,
            "negligible": 1,
            "unknown": 0,
        }

        priorities = [cve["priority"] for cve in grouped_cves["cves"]]

        # Check that they are grouped by desc priority (critical -> unknown)
        numeric_priorities = [PRIORITY_ORDER[p] for p in priorities]
        assert numeric_priorities == sorted(
            numeric_priorities, reverse=True
        ), f"CVEs are not sorted from highest to lowest priority: {priorities}"

        # Check that CVEs with same priority are ordered by publication date
        priority_buckets = defaultdict(list)
        for cve in grouped_cves["cves"]:
            dt = datetime.fromisoformat(cve["published"])
            priority_buckets[cve["priority"]].append(dt)

        for priority, dates in priority_buckets.items():
            assert dates == sorted(dates, reverse=True), (
                f"CVEs with priority '{priority}' are not in descending "
                f"publish order: {dates}"
            )

        # Check that CVE with a missing status is excluded from the payload
        for cve in grouped_cves["cves"]:
            is_present = "CVE-9999-0001" in cve.values()

        assert is_present is False

        # Check that grouped CVEs of same priority can be ordered by
        # asc publication date
        grouped_cves_asc = self.client.get(
            "/security/cves.json?group_by=priority&order=ascending"
        ).json
        cves_asc = grouped_cves_asc["cves"]

        # Rebuild priority buckets
        priority_buckets_asc = defaultdict(list)
        for cve in cves_asc:
            dt = datetime.fromisoformat(cve["published"])
            priority_buckets_asc[cve["priority"]].append(dt)

        for priority, dates in priority_buckets_asc.items():
            assert dates == sorted(dates), (
                f"CVEs with priority '{priority}' are not in ascending "
                f"publish order: {dates}"
            )

    def test_cve_sort_by_functionality(self):
        """
        Tests that CVEs can be sorted by updated_at or published field
        and can be ordered by descending or ascending values.
        """

        # Add CVEs at different intervals to create separate publish dates
        add_cves_response1 = self.client.put(
            "/security/updates/cves.json",
            json=[
                payloads.cve2,
            ],
        )

        add_cves_response2 = self.client.put(
            "/security/updates/cves.json",
            json=[
                payloads.cve3,
            ],
        )

        add_cves_response3 = self.client.put(
            "/security/updates/cves.json",
            json=[
                payloads.cve4,
            ],
        )

        assert add_cves_response1.status_code == 200
        assert add_cves_response2.status_code == 200
        assert add_cves_response3.status_code == 200

        # Sorting by publish date is the default and should not
        # need to be explicitly passed
        sorted_cves1_desc = self.client.get("/security/cves.json").json
        sorted_cves1_desc_with_param = self.client.get(
            "/security/cves.json?sort_by=published"
        ).json

        # Check that behavior is the same with or without param
        assert sorted_cves1_desc == sorted_cves1_desc_with_param

        # Check sorting by publish date (desc)
        assert (
            sorted_cves1_desc["cves"][0]["published"]
            > sorted_cves1_desc["cves"][1]["published"]
        )
        assert (
            sorted_cves1_desc["cves"][1]["published"]
            > sorted_cves1_desc["cves"][2]["published"]
        )

        # Check ordering by asc value
        sorted_cves1_asc = self.client.get(
            "/security/cves.json?sort_by=published&order=ascending"
        ).json

        assert (
            sorted_cves1_asc["cves"][0]["published"]
            < sorted_cves1_asc["cves"][1]["published"]
        )
        assert (
            sorted_cves1_asc["cves"][1]["published"]
            < sorted_cves1_asc["cves"][2]["published"]
        )

        # Make updates to existing CVEs to update updated_at field
        payloads.cve2["codename"] = "new_name2"
        payloads.cve3["codename"] = "new_name3"
        payloads.cve4["codename"] = "new_name4"

        update_cves_response1 = self.client.put(
            "/security/updates/cves.json",
            json=[payloads.cve2],
        )

        update_cves_response2 = self.client.put(
            "/security/updates/cves.json",
            json=[payloads.cve3],
        )

        update_cves_response3 = self.client.put(
            "/security/updates/cves.json",
            json=[payloads.cve4],
        )

        assert update_cves_response1.status_code == 200
        assert update_cves_response2.status_code == 200
        assert update_cves_response3.status_code == 200

        # Check sorting by updated_at field (desc)
        sorted_cves2_desc = self.client.get(
            "/security/cves.json?sort_by=updated"
        ).json

        assert (
            sorted_cves2_desc["cves"][0]["updated_at"]
            > sorted_cves2_desc["cves"][1]["updated_at"]
        )
        assert (
            sorted_cves2_desc["cves"][1]["updated_at"]
            > sorted_cves2_desc["cves"][2]["updated_at"]
        )

        # Check ordering by asc value
        sorted_cves2_asc = self.client.get(
            "/security/cves.json?sort_by=updated&order=ascending"
        ).json

        assert (
            sorted_cves2_asc["cves"][0]["updated_at"]
            < sorted_cves2_asc["cves"][1]["updated_at"]
        )
        assert (
            sorted_cves2_asc["cves"][1]["updated_at"]
            < sorted_cves2_asc["cves"][2]["updated_at"]
        )

    def test_released_cves_endpoint(self):
        """
        Tests that /security/released/cves.json:
        - returns successfully
        - returns only released CVEs with an active status
        - allows filtering by package and version
        """

        # Add releases because the DB only
        # includes 1 release upon initialization
        add_release_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release
        )
        add_release2_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release2
        )
        add_release3_response = self.client.post(
            "/security/updates/releases.json", json=payloads.release3
        )

        assert add_release_response.status_code == 200
        assert add_release2_response.status_code == 200
        assert add_release3_response.status_code == 200

        # Add cves with different statuses because the
        # DB only includes 1 cve upon initialization
        add_cves_response = self.client.put(
            "/security/updates/cves.json",
            json=[
                payloads.cve2,
                payloads.cve3,
                payloads.cve4,
                payloads.cve5,
                payloads.cve6,
                payloads.cve7,
                payloads.cve8,
            ],
        )
        assert add_cves_response.status_code == 200

        cves_response = self.client.get("/security/released/cves.json")
        # Check that the response is successful
        assert cves_response.status_code == 200

        returned_cve_ids = {cve["id"] for cve in cves_response.json["cves"]}

        expected_cve_ids = {
            "CVE-9999-0002",  # released in 'realtime'
            "CVE-9999-0003",  # released in 'esm-infra-legacy'
            "CVE-9999-0004",  # released (standard)
            "CVE-9999-0005",  # released in 'testrelease3'
            "CVE-9999-0006",  # released in 'testrelease2'
        }

        # Check for unexpected IDs in the response
        for cve_id in returned_cve_ids:
            assert cve_id in expected_cve_ids, (
                f"Unexpected CVE ID in response: '{cve_id}'\n"
                f"Expected one of: {sorted(expected_cve_ids)}"
            )

        # Check for missing expected IDs
        for expected_id in expected_cve_ids:
            assert expected_id in returned_cve_ids, (
                f"Expected CVE ID not found in response: '{expected_id}'\n"
                f"Returned CVEs: {sorted(returned_cve_ids)}"
            )

        # Confirm that only CVEs with an active status are returned
        # CVE with id CVE-9999-0001 should not be present
        assert not any(
            cve["id"] == "CVE-9999-0001" for cve in cves_response.json["cves"]
        ), "Inactive CVE ID 'CVE-9999-0001' found in response."

        # Test filtering by package
        filtered_cves_response_package = self.client.get(
            "/security/released/cves.json?package=test_package_3"
        )

        # Expected CVE IDs for package=test_package_3
        expected_package_cve_ids = {
            "CVE-9999-0004",
            "CVE-9999-0005",
            "CVE-9999-0006",
        }

        returned_package_cve_ids = {
            cve["id"] for cve in filtered_cves_response_package.json["cves"]
        }

        assert returned_package_cve_ids == expected_package_cve_ids, (
            "Filtered CVEs by package returned unexpected results.\n"
            f"Expected: {expected_package_cve_ids}\n"
            f"Got: {returned_package_cve_ids}"
        )

        # Test filtering by version
        filtered_cves_response_version = self.client.get(
            "/security/released/cves.json?version=testrelease2"
        )

        expected_version_cve_ids = {"CVE-9999-0006"}

        returned_version_cve_ids = {
            cve["id"] for cve in filtered_cves_response_version.json["cves"]
        }

        assert returned_version_cve_ids == expected_version_cve_ids, (
            "Filtered CVEs by version returned unexpected results.\n"
            f"Expected: {expected_version_cve_ids}\n"
            f"Got: {returned_version_cve_ids}"
        )

        # Test filtering by version(exact match) and package(fuzzy match)
        filtered_cves_response_version_package = self.client.get(
            "/security/released/cves.json?version=testrelease&package=sql"
        )

        expected_version_package_ids = {"CVE-9999-0002", "CVE-9999-0003"}

        returned_version_package_ids = {
            cve["id"]
            for cve in filtered_cves_response_version_package.json["cves"]
        }

        assert returned_version_package_ids == expected_version_package_ids, (
            "Filtered CVEs by version and package returned unexpected "
            "results.\n"
            f"Expected: {expected_version_package_ids}\n"
            f"Got: {returned_version_package_ids}"
        )

    def test_sitemap_cves(self):
        response = self.client.get("/security/sitemap/cves.json")

        assert response.status_code == 200
        # Check that the response includes id and publish date
        cves = response.json["cves"]
        for cve in cves:
            assert set(cve.keys()) == {"id", "published"}

    def test_bulk_upsert_cves_returns_422_for_invalid_cve(self):
        cve = payloads.cve1.copy()
        cve["hello"] = "world"

        response = self.client.put("/security/updates/cves.json", json=[cve])

        assert response.status_code == 422
        assert "Unknown field." in response.json["errors"]

    def test_bulk_upsert_cves(self):
        response_1 = self.client.get(
            f"/security/cves/{self.models['cve'].id}.json"
        )
        assert response_1.status_code == 200

        response_2 = self.client.get(
            f"/security/cves/{payloads.cve1['id']}.json"
        )
        assert response_2.status_code == 404

        response_3 = self.client.put(
            "/security/updates/cves.json",
            json=[
                payloads.cve1,
                payloads.cve2,
                payloads.cve3,
                payloads.cve9,
            ],
        )
        assert response_3.status_code == 200

        response = self.client.get(
            f"/security/cves/{payloads.cve1['id']}.json"
        )
        assert response.status_code == 200

        response = self.client.get(
            f"/security/cves/{payloads.cve2['id']}.json"
        )
        assert response.status_code == 200

        response = self.client.get(
            f"/security/cves/{payloads.cve3['id']}.json"
        )
        assert response.status_code == 200

        response = self.client.get(
            f"/security/cves/{payloads.cve9['id']}.json"
        )
        assert response.status_code == 200

    def test_bulk_upsert_cve_accepts_null_cvss4_fields(self):
        """
        The CVSS4 import schema should keep accepting explicit JSON nulls
        anywhere in the nested chain. Ingestion sources currently omit
        these fields rather than sending null, but this is a safety net
        in case that ever changes.
        """
        response = self.client.put(
            "/security/updates/cves.json",
            json=[
                payloads.cve_cvss4_null,
                payloads.cve_cvss4_top_level_null,
            ],
        )
        assert response.status_code == 200

        response = self.client.get(
            f"/security/cves/{payloads.cve_cvss4_null['id']}.json"
        )
        assert response.status_code == 200

        response = self.client.get(
            f"/security/cves/{payloads.cve_cvss4_top_level_null['id']}.json"
        )
        assert response.status_code == 200

    def test_cve_multi_source_cvss_and_headline_round_trip(self):
        payload = payloads.cve_multi_source_cvss
        response = self.client.put(
            "/security/updates/cves.json", json=[payload]
        )
        assert response.status_code == 200

        response = self.client.get(f"/security/cves/{payload['id']}.json")
        assert response.status_code == 200
        assert response.json["headline_cvss"] == payload["headline_cvss"]
        assert response.json["cvss3"] == payload["cvss3"]

        v3 = response.json["impact"]["baseMetricV3"]
        assert [s["source"] for s in v3["sources"]] == ["nvd", "ubuntu"]
        assert v3["sources"][1]["cvssV3"]["baseScore"] == 5.5
        v4 = response.json["impact"]["baseMetricV4"]
        assert v4["sources"][0]["cvssV4"]["baseSeverity"] == "HIGH"

    def test_delete_non_existing_cve_returns_404(self):
        response = self.client.delete(
            f"/security/updates/cves/{payloads.cve1['id']}.json"
        )

        assert response.status_code == 404

    def test_delete_cve(self):
        response = self.client.delete(
            f"/security/updates/cves/{self.models['cve'].id}.json"
        )
        assert response.status_code == 200

    def test_usn_not_exists(self):
        response = self.client.get("/security/notices/USN-0000-00.json")

        assert response.status_code == 404

    def test_usn(self):
        response = self.client.get(
            f"/security/notices/{self.models['notice'].id}.json"
        )

        assert response.status_code == 200
        assert response.json["cves_ids"] == self.models["notice"].cves_ids
        assert (
            response.json["cves"][0]["id"] == self.models["notice"].cves[0].id
        )
        assert response.json["cves"][0]["notices_ids"] == [
            self.models["notice"].id
        ]

        # related_notices in payload
        assert response.json["related_notices"] == []

        # Test request limit
        response = self.client.get("/security/notices.json?limit=21")
        assert response.status_code == 422

        # Test cves field
        cve_id = self.models["notice"].cves[0].id

        test_cve = make_cve("CVE-9999-0001")
        test_notice = make_notice("USN-9999-0001", cves=[test_cve])
        self.db.session.add(test_cve)
        self.db.session.add(test_notice)
        self.db.session.commit()

        response = self.client.get(f"/security/notices.json?cves={cve_id}")
        assert response.status_code == 200
        assert cve_id in response.json["notices"][0]["cves_ids"]
        assert (
            response.json["notices"][0]["cves"][0]["id"]
            == self.models["notice"].cves[0].id
        )
        assert response.json["notices"][0]["cves"][0]["notices_ids"] == [
            self.models["notice"].id
        ]

        # related_notices in payload
        assert response.json["notices"][0]["related_notices"] == []

        response = self.client.get(
            f"/security/notices.json?cves={cve_id},{test_cve.id}"
        )

        assert response.status_code == 200
        assert len(response.json["notices"]) == 2
        # Check for either cve_id in the returned notices
        assert (
            cve_id in response.json["notices"][0]["cves_ids"]
            or test_cve.id in response.json["notices"][0]["cves_ids"]
        )
        assert (
            test_cve.id in response.json["notices"][0]["cves_ids"]
            or cve_id in response.json["notices"][0]["cves_ids"]
        )

    def test_multiple_usn(self):
        response = self.client.get("/security/notices.json")

        assert response.status_code == 200
        # Should include cve
        assert (
            self.models["notice"].id
            in response.json["notices"][0]["cves"][0]["notices_ids"]
        )

    def test_v2_notices_exclude_hidden_notice_ids(self):
        # A CVE linked to both a visible and a hidden notice
        shared_cve = make_cve("CVE-9999-1000")
        visible_notice = make_notice("USN-9999-1000", cves=[shared_cve])
        hidden_notice = make_notice(
            "USN-9999-1001", is_hidden=True, cves=[shared_cve]
        )
        self.db.session.add_all([shared_cve, visible_notice, hidden_notice])
        self.db.session.commit()

        def cve_notices_ids(cves):
            return {nid for cve in cves for nid in cve["notices_ids"]}

        def get_json(path):
            # Expire cached objects so each request re-reads from the DB,
            # as independent requests would in production.
            self.db.session.expire_all()
            return self.client.get(path).get_json()

        # get_notice_v2 detail response shape: {"cves": [...]}
        detail = get_json("/security/notices/USN-9999-1000.json")
        assert "USN-9999-1000" in cve_notices_ids(detail["cves"])
        assert "USN-9999-1001" not in cve_notices_ids(detail["cves"])

        detail = get_json(
            "/security/notices/USN-9999-1000.json?show_hidden=true"
        )
        assert "USN-9999-1001" in cve_notices_ids(detail["cves"])

        # get_notices_v2 list response shape: {"notices": [{"cves": [...]}]}
        listing = get_json("/security/notices.json?cves=CVE-9999-1000")
        assert "USN-9999-1001" not in cve_notices_ids(
            listing["notices"][0]["cves"]
        )

        listing = get_json(
            "/security/notices.json?cves=CVE-9999-1000&show_hidden=true"
        )
        assert "USN-9999-1001" in cve_notices_ids(
            listing["notices"][0]["cves"]
        )

    def test_page_notice(self):
        response = self.client.get("/security/page/notices.json")

        assert response.status_code == 200
        assert (
            response.json["notices"][0]["cves_ids"]
            == self.models["notice"].cves_ids
        )
        # Should not include cves
        assert response.json["notices"][0].get("cves") is None

        # Test details field
        response = self.client.get(
            (
                "/security/page/notices.json?"
                f"details={self.models['notice'].id[:3]}"
            )
        )

        assert response.status_code == 200
        assert response.json["notices"][0]["id"] == self.models["notice"].id

        # Test cve_id field
        response = self.client.get(
            (
                "/security/page/notices.json"
                f"?cve_id={self.models['notice'].cves[0].id}"
            )
        )

        assert response.status_code == 200
        assert response.json["notices"][0]["id"] == self.models["notice"].id

        response = self.client.get(
            (
                "/security/page/notices.json?"
                f"release={self.models['notice'].releases[0].codename}"
            )
        )

        assert response.status_code == 200
        assert (
            response.json["notices"][0]["releases"][0]["codename"]
            == self.models["notice"].releases[0].codename
        )

    def test_flat_notices(self):
        # Build test releases and notices
        test_cve = make_cve("CVE-1111-0002")
        test_release = make_release(
            codename="test_release",
            version="00.06",
            name="Ubuntu Testrelease 00.06 LTS",
        )
        test_release2 = make_release(
            codename="test_release2",
            version="00.07",
            name="Ubuntu Testrelease 00.07 LTS",
        )
        test_release3 = make_release(
            codename="test_release3",
            version="00.08",
            name="Ubuntu Testrelease 00.08 LTS",
        )
        test_notice = make_notice(
            "USN-9999-0003",
            releases=[test_release, test_release2],
            cves=[test_cve],
            details="Test release details Linux-1",
        )
        test_notice2 = make_notice(
            "USN-9999-0004",
            releases=[test_release],
            cves=[test_cve],
            details="Test release details Linux-2",
        )
        test_notice3 = make_notice(
            "USN-9999-0005",
            releases=[test_release3],
            cves=[test_cve],
            details="Test release details Firefox",
        )

        self.db.session.add(test_cve)
        self.db.session.add(test_release)
        self.db.session.add(test_release2)
        self.db.session.add(test_release3)
        self.db.session.add(test_notice)
        self.db.session.add(test_notice2)
        self.db.session.add(test_notice3)

        self.db.session.commit()

        response = self.client.get("/security/flat/notices.json")
        assert response.status_code == 200

        assert response.json["total_results"] == 4

        expected_ids_base = {
            "USN-9999-0005",
            "USN-9999-0004",
            "USN-9999-0003",
            "USN-1111-01",
        }

        for notice in response.json["notices"]:
            notice_id = notice.get("id")
            assert notice_id in expected_ids_base, (
                f"Unexpected notice ID in response: '{notice_id}'\n"
                f"Expected one of: {expected_ids_base}"
            )

        # Test details query parameter
        response_details = self.client.get(
            ("/security/flat/notices.json?details=linux")
        )

        assert response_details.status_code == 200

        expected_ids_details = {
            "USN-9999-0004",
            "USN-9999-0003",
        }

        for notice in response_details.json["notices"]:
            notice_id = notice.get("id")
            assert notice_id in expected_ids_details, (
                f"Unexpected notice ID in response: '{notice_id}'\n"
                f"Expected one of: {expected_ids_details}"
            )
        assert response_details.json["total_results"] == 2

        # Test releases query parameter
        response_releases = self.client.get(
            ("/security/flat/notices.json?release=test_release2")
        )
        assert response_releases.status_code == 200
        assert response_releases.json["total_results"] == 1
        assert response_releases.json["notices"][0]["id"] == "USN-9999-0003"

    def test_page_usns_multiple_releases_filter(self):
        # Build test releases and notices
        test_cve = make_cve("CVE-1111-0002")
        test_release = make_release(
            codename="test_release",
            version="00.06",
            name="Ubuntu Testrelease 00.06 LTS",
        )
        test_release2 = make_release(
            codename="test_release2",
            version="00.07",
            name="Ubuntu Testrelease 00.07 LTS",
        )
        test_release3 = make_release(
            codename="test_release3",
            version="00.08",
            name="Ubuntu Testrelease 00.08 LTS",
        )
        test_notice = make_notice(
            "USN-9999-0003",
            releases=[test_release, test_release2],
            cves=[test_cve],
        )
        test_notice2 = make_notice(
            "USN-9999-0004", releases=[test_release], cves=[test_cve]
        )
        test_notice3 = make_notice(
            "USN-9999-0005", releases=[test_release3], cves=[test_cve]
        )

        self.db.session.add(test_cve)
        self.db.session.add(test_release)
        self.db.session.add(test_release2)
        self.db.session.add(test_release3)
        self.db.session.add(test_notice)
        self.db.session.add(test_notice2)
        self.db.session.add(test_notice3)

        self.db.session.commit()

        multiple_releases_response = self.client.get(
            "/security/page/notices.json?"
            "release=test_release2&release=test_release3"
        )
        # Check that the response is succesful and contains expected notices
        valid_ids = {"USN-9999-0005", "USN-9999-0003"}

        assert multiple_releases_response.status_code == 200
        assert multiple_releases_response.json["total_results"] == 2
        for notice in multiple_releases_response.json["notices"]:
            assert notice["id"] in valid_ids

    def test_usns_returns_200_for_non_existing_release(self):
        response = self.client.get("/security/notices.json?release=no-exist")

        assert response.status_code == 200
        assert "Cannot find a release with codename" not in response.json.get(
            "errors", []
        )

    def test_sitemap_notices(self):
        response = self.client.get("/security/sitemap/notices.json")

        assert response.status_code == 200
        # Check that the response includes id and publish date
        notices = response.json["notices"]
        for notice in notices:
            assert set(notice.keys()) == {"id", "published"}

    def test_create_usn(self):
        response = self.client.post(
            "/security/updates/notices.json", json=payloads.notice
        )

        assert response.status_code == 200

    def test_create_ssn_usn(self):
        response = self.client.post(
            "/security/updates/notices.json", json=payloads.ssn_notice
        )

        assert response.status_code == 200

    def test_create_usn_returns_422_for_non_unique_id(self):
        # Create USN
        response_1 = self.client.post(
            "/security/updates/notices.json", json=payloads.notice
        )
        assert response_1.status_code == 200

        # Create again
        response_2 = self.client.post(
            "/security/updates/notices.json", json=payloads.notice
        )
        assert response_2.status_code == 422
        assert (
            f"'{payloads.notice['id']}' already exists"
            in response_2.json["errors"]
        )

    def test_create_usn_returns_422_for_unknown_field(self):
        notice = payloads.notice.copy()
        notice["unknown"] = "field"

        response = self.client.post(
            "/security/updates/notices.json", json=notice
        )

        assert response.status_code == 422
        assert "Unknown field." in response.json["errors"]

    def test_update_usn(self):
        instructions = "Instructions were updated!"

        # Create first
        notice = payloads.notice.copy()
        response_1 = self.client.post(
            "/security/updates/notices.json", json=notice
        )
        assert response_1.status_code == 200

        # Update
        notice["instructions"] = instructions
        response_2 = self.client.put(
            f"/security/updates/notices/{notice['id']}.json", json=notice
        )
        assert response_2.status_code == 200

        # Get
        response_3 = self.client.get(f"/security/notices/{notice['id']}.json")
        assert response_3.json["instructions"] == instructions

    def test_create_usn_with_existing_and_new_cves(self):
        existing_cve = self.models["cve"]

        notice = payloads.notice.copy()
        notice["cves"] = [existing_cve.id, "CVE-9999-0003", "CVE-9999-0004"]
        response_1 = self.client.post(
            "/security/updates/notices.json", json=notice
        )
        assert response_1.status_code == 200

        # Get
        response_2 = self.client.get(f"/security/notices/{notice['id']}.json")
        assert sorted(response_2.json["cves_ids"]) == sorted(notice["cves"])

        # The existing CVE keeps its data and gains the notice
        response_3 = self.client.get(f"/security/cves/{existing_cve.id}.json")
        assert response_3.json["priority"] == existing_cve.priority
        assert sorted(response_3.json["notices_ids"]) == sorted(
            [self.models["notice"].id, notice["id"]]
        )

    def test_update_usn_replaces_cves(self):
        existing_cve = self.models["cve"]

        # Create first
        notice = payloads.notice.copy()
        notice["cves"] = [existing_cve.id, "CVE-9999-0003", "CVE-9999-0004"]
        response_1 = self.client.post(
            "/security/updates/notices.json", json=notice
        )
        assert response_1.status_code == 200

        # Update
        notice["cves"] = ["CVE-9999-0004", "CVE-9999-0005"]
        response_2 = self.client.put(
            f"/security/updates/notices/{notice['id']}.json", json=notice
        )
        assert response_2.status_code == 200

        # Get
        response_3 = self.client.get(f"/security/notices/{notice['id']}.json")
        assert sorted(response_3.json["cves_ids"]) == sorted(notice["cves"])

        # The removed CVE loses the notice
        response_4 = self.client.get(f"/security/cves/{existing_cve.id}.json")
        assert response_4.json["notices_ids"] == [self.models["notice"].id]

    def test_update_usn_returns_404_for_non_existing_id(self):
        response = self.client.put(
            f"/security/updates/notices/{payloads.notice['id']}.json",
            json=payloads.notice,
        )

        assert response.status_code == 404

    def test_update_usn_returns_422_for_unknown_field(self):
        notice = payloads.notice.copy()
        notice["unknown"] = "field"

        response = self.client.put(
            f"/security/updates/notices/{notice['id']}.json", json=notice
        )

        assert response.status_code == 422
        assert "Unknown field." in response.json["errors"]

    def test_delete_usn_returns_404_for_non_existing_usn(self):
        response = self.client.delete(
            f"/security/updates/notices/{payloads.notice['id']}.json"
        )

        assert response.status_code == 404

    def test_delete_usn(self):
        # Create USN first
        response = self.client.post(
            "/security/updates/notices.json", json=payloads.notice
        )
        assert response.status_code == 200

        # Now delete it
        response = self.client.delete(
            f"/security/updates/notices/{payloads.notice['id']}.json"
        )
        assert response.status_code == 200

    def test_create_release(self):
        response = self.client.post(
            "/security/updates/releases.json", json=payloads.release
        )

        assert response.status_code == 200

    def test_create_existing_release_returns_422(self):
        # Create release
        response_1 = self.client.post(
            "/security/updates/releases.json", json=payloads.release
        )
        assert response_1.status_code == 200

        # Create release again
        response_2 = self.client.post(
            "/security/updates/releases.json", json=payloads.release
        )
        assert response_2.status_code == 422
        assert (
            f"Release with codename '{payloads.release['codename']}'"
            " already exists"
        ) in response_2.json["errors"]

    def test_delete_non_existing_release_returns_404(self):
        response = self.client.delete(
            "/security/updates/releases/no-exist.json"
        )

        assert response.status_code == 404

    def test_delete_release(self):
        # Create release first
        response_1 = self.client.post(
            "/security/updates/releases.json", json=payloads.release
        )
        assert response_1.status_code == 200

        # Delete release
        response = self.client.delete(
            f"/security/updates/releases/{payloads.release['codename']}.json"
        )
        assert response.status_code == 200


if __name__ == "__main__":
    unittest.main()

import json
import os
import unittest
from unittest.mock import patch

os.environ.setdefault("GITHUB_TOKEN", "test-token")

import httpx

import main


class GooglePlacesTests(unittest.IsolatedAsyncioTestCase):
    async def test_github_includes_only_public_repositories(self):
        async def handler(request):
            if request.url.path == "/search/users":
                return httpx.Response(200, json={"items": [{"login": "example-user"}]})
            if request.url.path == "/users/example-user":
                return httpx.Response(
                    200,
                    json={
                        "login": "example-user",
                        "html_url": "https://github.com/example-user",
                        "public_repos": 1,
                    },
                )
            if request.url.path == "/users/example-user/repos":
                self.assertEqual(request.url.params["type"], "public")
                return httpx.Response(
                    200,
                    json=[
                        {
                            "name": "public-project",
                            "full_name": "example-user/public-project",
                            "html_url": "https://github.com/example-user/public-project",
                            "stargazers_count": 7,
                            "forks_count": 2,
                            "topics": ["python"],
                            "private": False,
                        },
                        {
                            "name": "private-project",
                            "full_name": "example-user/private-project",
                            "private": True,
                        },
                    ],
                )
            self.fail(f"Unexpected GitHub endpoint: {request.url.path}")

        async with httpx.AsyncClient(
            transport=httpx.MockTransport(handler)
        ) as client:
            result = await main.collect_github(client, "person@example.com")

        self.assertEqual(result["repositories_status"], "ok")
        self.assertEqual(
            [repo["name"] for repo in result["repositories"]], ["public-project"]
        )
        self.assertEqual(result["repositories"][0]["topics"], ["python"])

    async def test_text_search_requests_reviews_and_normalizes_place_data(self):
        async def handler(request):
            self.assertEqual(request.method, "POST")
            self.assertEqual(
                request.headers["X-Goog-FieldMask"],
                "places.id,places.displayName,places.formattedAddress,"
                "places.googleMapsUri,places.rating,places.userRatingCount,places.reviews",
            )
            self.assertEqual(json.loads(request.content)["textQuery"], "Ada Example")
            return httpx.Response(
                200,
                json={
                    "places": [
                        {
                            "id": "place-123",
                            "displayName": {"text": "Example Cafe"},
                            "formattedAddress": "1 Example Street",
                            "googleMapsUri": "https://maps.google.com/?cid=123",
                            "rating": 4.5,
                            "userRatingCount": 20,
                            "reviews": [
                                {
                                    "rating": 5,
                                    "text": {"text": "Excellent coffee"},
                                    "publishTime": "2026-01-02T03:04:05Z",
                                    "relativePublishTimeDescription": "a month ago",
                                    "authorAttribution": {
                                        "displayName": "Public Reviewer",
                                        "uri": "https://profiles.example/reviewer",
                                    },
                                    "googleMapsUri": "https://maps.google.com/review/1",
                                }
                            ],
                        }
                    ]
                },
            )

        candidates = [{"name": "Ada Example", "matched_by": "github_name"}]
        with patch.object(main, "GOOGLE_PLACES_API_KEY", "test-key"):
            async with httpx.AsyncClient(
                transport=httpx.MockTransport(handler)
            ) as client:
                result = await main.collect_google_places_by_name(client, candidates)

        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["places"][0]["name"], "Example Cafe")
        self.assertEqual(result["places"][0]["reviews"][0]["text"], "Excellent coffee")
        self.assertEqual(
            result["places"][0]["reviews"][0]["author_name"], "Public Reviewer"
        )
        self.assertIn("not evidence", result["match_notice"])

    async def test_search_reports_missing_api_key(self):
        with patch.object(main, "GOOGLE_PLACES_API_KEY", None):
            async with httpx.AsyncClient() as client:
                result = await main.collect_google_places_by_name(
                    client, [{"name": "Ada Example", "matched_by": "github_name"}]
                )

        self.assertEqual(result["status"], "not_configured")
        self.assertIn("GOOGLE_PLACES_API_KEY", result["error"])

    def test_cache_keeps_only_exempt_place_ids(self):
        payload = {
            "profiles": {
                "maps": {
                    "status": "ok",
                    "query": "Ada Example",
                    "places": [
                        {
                            "id": "place-123",
                            "name": "Example Cafe",
                            "address": "1 Example Street",
                            "reviews": [{"text": "Excellent coffee"}],
                        }
                    ],
                }
            }
        }

        stored = main._payload_for_cache(payload)

        self.assertEqual(stored["profiles"]["maps"]["places"], [{"id": "place-123"}])
        self.assertEqual(payload["profiles"]["maps"]["places"][0]["name"], "Example Cafe")

    async def test_cached_search_returns_without_live_collector_state(self):
        cached = {"profiles": {}}
        with patch.object(main, "get_cached_search", return_value=cached):
            result = await main.search_email(
                main.SearchRequest(email="person@example.com")
            )

        self.assertIn("maps", result["profiles"])
        self.assertEqual(result["profiles"]["maps"]["review_search_status"], "empty")


class IdentityWebSearchTests(unittest.IsolatedAsyncioTestCase):
    def test_google_maps_search_targets_exact_email_and_discovered_handle(self):
        queries = []

        class FakeDDGS:
            def __init__(self, timeout):
                self.timeout = timeout

            def text(self, query, max_results, backend):
                queries.append(query)
                if '"person@example.com"' in query:
                    return [{
                        "href": "https://www.google.com/maps/contrib/123",
                        "title": "Google Maps contribution",
                        "body": "person@example.com",
                    }]
                if '"public_handle"' in query:
                    return [{
                        "href": "https://www.google.com/maps/contrib/456",
                        "title": "Reviews by public_handle",
                        "body": "Google Maps public profile",
                    }]
                return []

        email_mentions = [{
            "url": "https://www.reddit.com/user/public_handle/",
            "matched_on": "email",
        }]
        with patch.object(main, "DDGS", FakeDDGS):
            mentions = main._sync_google_maps_mentions(
                "person@example.com", email_mentions
            )

        self.assertIn('"person@example.com" site:google.com/maps', queries)
        self.assertIn('"public_handle" site:google.com/maps', queries)
        self.assertEqual(
            [mention["matched_on"] for mention in mentions],
            ["email", "email_username"],
        )

    def test_extracts_usernames_only_from_exact_email_profile_links(self):
        mentions = [
            {
                "url": "https://www.reddit.com/user/public_handle/",
                "matched_on": "email",
            },
            {
                "url": "https://www.instagram.com/name_candidate/",
                "matched_on": "name_candidate",
            },
        ]

        self.assertEqual(
            main._usernames_from_email_mentions(mentions),
            [{
                "username": "public_handle",
                "source_url": "https://www.reddit.com/user/public_handle/",
            }],
        )

    async def test_searches_public_indexes_for_handle_found_on_exact_email_page(self):
        def fake_search(username, full_name, company_name=None):
            if username == "public_handle" and full_name is None:
                return [{
                    "url": "https://social.example/public_handle",
                    "title": "public_handle",
                    "snippet": "Public profile",
                    "matched_on": "username",
                    "matched_terms": [username],
                    "match_confidence": "medium",
                }]
            return []

        email_mentions = [{
            "url": "https://www.reddit.com/user/public_handle/",
            "matched_on": "email",
        }]
        with patch.object(main, "_sync_identity_search", side_effect=fake_search):
            mentions = await main.collect_identity_mentions(
                None, None, email_mentions=email_mentions
            )

        self.assertEqual(len(mentions), 1)
        self.assertEqual(mentions[0]["matched_on"], "email_username")
        self.assertEqual(mentions[0]["username_source_url"], email_mentions[0]["url"])

    def test_name_search_returns_labeled_candidates_without_username(self):
        queries = []

        class FakeDDGS:
            def __init__(self, timeout):
                self.timeout = timeout

            def text(self, query, max_results, backend):
                queries.append(query)
                if query == '"Ada Example" "Acme Labs"':
                    return [
                        {
                            "href": "https://acme.example/team/ada",
                            "title": "Ada Example - Acme Labs",
                            "body": "Public team page",
                        }
                    ]
                if query == '"Ada Example"':
                    return [
                        {
                            "href": "https://blog.example/ada",
                            "title": "Ada Example portfolio",
                            "body": "Personal projects",
                        }
                    ]
                return []

        with patch.object(main, "DDGS", FakeDDGS):
            mentions = main._sync_identity_search(None, "Ada Example", "Acme Labs")

        self.assertIn('"Ada Example" "Acme Labs"', queries)
        self.assertIn('"Ada Example"', queries)
        self.assertEqual(
            [mention["matched_on"] for mention in mentions],
            ["name_and_company", "name_candidate"],
        )
        self.assertEqual(
            [mention["match_confidence"] for mention in mentions],
            ["medium", "low"],
        )

    def test_linkedin_name_search_keeps_indexed_title_and_snippet(self):
        class FakeDDGS:
            def __init__(self, timeout):
                self.timeout = timeout

            def text(self, query, max_results, backend):
                return [{
                    "href": "https://www.linkedin.com/in/ada-example",
                    "title": "Ada Example - Example Labs | LinkedIn",
                    "body": "Public headline and location from the indexed profile.",
                }]

        with patch.object(main, "DDGS", FakeDDGS):
            profile = main._sync_linkedin_by_name(
                [{"name": "Ada Example", "matched_by": "github_name"}]
            )

        self.assertEqual(profile["url"], "https://www.linkedin.com/in/ada-example")
        self.assertEqual(profile["title"], "Ada Example - Example Labs")
        self.assertEqual(
            profile["snippet"],
            "Public headline and location from the indexed profile.",
        )
        recovered = main._linkedin_profile_from_posts(
            [{
                "url": "https://www.linkedin.com/posts/ada-example_python-activity-1",
                "title": "Ada Example on LinkedIn",
            }],
            "Ada Example",
        )
        self.assertEqual(recovered["url"], "https://www.linkedin.com/in/ada-example")

    def test_search_falls_back_when_first_engine_is_blocked(self):
        calls = []

        class FakeDDGS:
            def __init__(self, timeout):
                self.timeout = timeout

            def text(self, query, max_results, backend):
                calls.append(backend)
                if backend == "yahoo":
                    raise main.DDGSException("blocked")
                if backend == "google":
                    return [{
                        "href": "https://www.linkedin.com/in/ada-example",
                        "title": "Ada Example - Example Labs | LinkedIn",
                        "body": "Public headline from the indexed profile.",
                    }]
                return []

        with patch.object(main, "DDGS", FakeDDGS):
            rows = main._ddgs_text('site:linkedin.com/in "Ada Example"', max_results=8, timeout=15)
            profile = main._sync_linkedin_by_name(
                [{"name": "Ada Example", "matched_by": "github_name"}]
            )

        self.assertEqual(calls[0], "yahoo")
        self.assertIn("google", calls)
        self.assertEqual(rows[0]["href"], "https://www.linkedin.com/in/ada-example")
        self.assertEqual(profile["url"], "https://www.linkedin.com/in/ada-example")
        self.assertEqual(profile["matched_by"], "github_name")

    def test_linkedin_can_match_a_known_username_slug(self):
        class FakeDDGS:
            def __init__(self, timeout):
                self.timeout = timeout

            def text(self, query, max_results, backend):
                if "adaexample" in query.replace("-", "").lower() or "ada-example" in query.lower():
                    return [{
                        "href": "https://www.linkedin.com/in/adaexample",
                        "title": "Ada Example | LinkedIn",
                        "body": "Public profile",
                    }]
                return []

        with patch.object(main, "DDGS", FakeDDGS):
            profile = main._sync_linkedin_by_name(
                [{"name": "Ada Example", "matched_by": "github_name"}],
                ["ada-example"],
            )

        self.assertEqual(profile["url"], "https://www.linkedin.com/in/adaexample")
        self.assertEqual(profile["matched_by"], "username")

    def test_linkedin_keeps_searching_when_first_engine_returns_other_people(self):
        class FakeDDGS:
            def __init__(self, timeout):
                self.timeout = timeout

            def text(self, query, max_results, backend):
                if backend == "yahoo":
                    return [{
                        "href": "https://www.linkedin.com/in/someone-else",
                        "title": "Someone Else | LinkedIn",
                        "body": "Unrelated public profile",
                    }]
                if backend == "google":
                    return [{
                        "href": "/url?q=https://www.linkedin.com/in/ada-example",
                        "title": "Ada Example - Example Labs | LinkedIn",
                        "body": "See https://www.linkedin.com/in/ada-example for the public profile.",
                    }]
                return []

        with patch.object(main, "DDGS", FakeDDGS):
            profile = main._sync_linkedin_by_name(
                [{"name": "Ada Example", "matched_by": "github_name"}]
            )

        self.assertEqual(profile["url"], "https://www.linkedin.com/in/ada-example")
        self.assertEqual(profile["matched_by"], "github_name")

    def test_linkedin_profile_can_be_built_from_name_candidate_mentions(self):
        mentions = [
            {
                "url": "https://in.linkedin.com/in/ada-example",
                "title": "Ada Example - Example Labs | LinkedInAda Example - GitHub",
                "snippet": "Public headline from the indexed LinkedIn profile.",
                "matched_on": "name_candidate",
            },
            {
                "url": "https://www.linkedin.com/in/other-person",
                "title": "Other Person | LinkedIn",
                "snippet": "Unrelated profile",
                "matched_on": "name_candidate",
            },
        ]
        profile = main._linkedin_profile_from_mentions(
            mentions,
            [{"name": "Ada Example", "matched_by": "github_name"}],
        )
        self.assertEqual(profile["url"], "https://in.linkedin.com/in/ada-example")
        self.assertEqual(profile["title"], "Ada Example - Example Labs")
        self.assertEqual(
            profile["snippet"],
            "Public headline from the indexed LinkedIn profile.",
        )
        self.assertEqual(profile["matched_by"], "github_name")

    def test_public_posts_keep_username_matches_and_drop_unrelated_hits(self):
        class FakeDDGS:
            def __init__(self, timeout):
                self.timeout = timeout

            def text(self, query, max_results, backend):
                if "linkedin.com/posts" in query and "ada-example" in query:
                    return [
                        {
                            "href": "https://www.linkedin.com/posts/ada-example_hello-activity-1",
                            "title": "Ada Example posted this",
                            "body": "ada-example shared a public update",
                        },
                        {
                            "href": "https://www.linkedin.com/posts/someone-else_hello-activity-2",
                            "title": "Other person",
                            "body": "unrelated post",
                        },
                    ]
                if "google.com/maps" in query:
                    return [
                        {
                            "href": "https://www.google.com/maps/contrib/123",
                            "title": "Reviews by ada-example",
                            "body": "Public Maps activity for ada-example",
                        },
                        {
                            "href": "https://www.google.com/maps/contrib/999",
                            "title": "Random reviewer",
                            "body": "A different person",
                        },
                        {
                            "href": "https://www.google.com/maps/search/ada-example",
                            "title": "Google Maps",
                            "body": "Find local businesses, view maps and get driving directions in Google Maps.",
                        },
                    ]
                return []

        with patch.object(main, "DDGS", FakeDDGS):
            posts = main._sync_public_posts("ada-example", "Ada Example")

        self.assertEqual(
            [post["url"] for post in posts["linkedin"]],
            ["https://www.linkedin.com/posts/ada-example_hello-activity-1"],
        )
        self.assertEqual(
            [post["url"] for post in posts["google"]],
            ["https://www.google.com/maps/contrib/123"],
        )

    def test_public_profile_probe_keeps_username_pages_with_bio(self):
        page = {
            "fetched": True,
            "title": "Sarasan (@thirusan21) • Instagram photos and videos",
            "summary": "6 Followers, 14 Following, 0 Posts - See Instagram photos and videos from Sarasan (@thirusan21)",
            "final_url": "https://www.instagram.com/thirusan21/",
            "image_url": "https://images.example/avatar.jpg",
        }
        self.assertTrue(main._profile_text_matches_username("thirusan21", page))
        self.assertEqual(
            main._clean_public_profile_bio("instagram", page["summary"]),
            "6 Followers, 14 Following, 0 Posts",
        )
        self.assertEqual(
            main._clean_public_profile_title(page["title"]),
            "Sarasan (@thirusan21)",
        )
        self.assertEqual(
            main._instagram_details_from_summary(page["summary"]),
            {"followers": 6, "following": 14, "posts": 0},
        )
        pinterest_html = (
            '{"full_name":"Sangeetha Thirunaukarasu","about":"","website_url":null,'
            '"follower_count":0,"following_count":0,"pin_count":0,"board_count":0,'
            '"created_at":"Fri, 28 Apr 2023 20:21:08 +0000",'
            '"image_medium_url":"https://i.pinimg.com/75x75_RS/example.jpg"}'
        )
        details = main._public_profile_details_from_html(pinterest_html, "pinterest")
        self.assertEqual(details["full_name"], "Sangeetha Thirunaukarasu")
        self.assertEqual(details["followers"], 0)
        self.assertEqual(details["boards"], 0)
        self.assertEqual(details["created_at"], "Fri, 28 Apr 2023 20:21:08 +0000")
        self.assertEqual(details["avatar_url"], "https://i.pinimg.com/75x75_RS/example.jpg")
        self.assertEqual(
            main._linkedin_headline("Sangeetha Thirunaukarasu - HCL GUVI", "Sangeetha Thirunaukarasu"),
            "HCL GUVI",
        )
        self.assertIsNone(
            main._location_from_profile_snippet(
                "I am a developer currently working at GUVI... Experience: HCL GUVI · Location: 625002. View Sangeetha T's profile on LinkedIn",
                "Sangeetha Thirunaukarasu",
            )
        )
        self.assertEqual(
            main._location_from_profile_snippet(
                "Experience: HCL GUVI · Location: Chennai, Tamil Nadu",
                "Sangeetha Thirunaukarasu",
            ),
            "Chennai, Tamil Nadu",
        )
        extracted = main.extract_places_from_profiles(
            {"full_name": "Ada Example", "location": "Chennai"},
            None,
            {"title": "Ada Example - Builder", "snippet": "Experience: Example · Location: Bengaluru"},
            None,
            {"places": [{"name": "Example Cafe", "address": "12 Main Street", "url": "https://maps.example/cafe"}]},
            [],
        )
        self.assertEqual(extracted["location"], "Chennai")
        self.assertEqual(
            [item["address"] for item in extracted["items"]],
            ["Chennai", "Bengaluru", "12 Main Street"],
        )
        generic = {"fetched": True, "title": "X", "summary": None, "final_url": "https://x.com/thirusan21"}
        self.assertFalse(main._profile_text_matches_username("missing-user", generic))
        tiktok_generic = {
            "fetched": True,
            "title": "TikTok - Make Your Day",
            "summary": None,
            "final_url": "https://www.tiktok.com/@thirusan21",
        }
        self.assertTrue(main._is_generic_profile_title(tiktok_generic["title"]))
        self.assertFalse(main._profile_text_matches_username("thirusan21", tiktok_generic))
        self.assertFalse(
            main._keep_public_social_profile({
                "platform": "tiktok",
                "url": tiktok_generic["final_url"],
                "username": "thirusan21",
                "title": "TikTok - Make Your Day",
                "public_page": tiktok_generic,
            })
        )
        self.assertIsNone(main._drop_generic_bio("Share your videos with friends, family and the world"))
        self.assertEqual(main._drop_generic_bio("6 Followers, 14 Following"), "6 Followers, 14 Following")

    async def test_social_profile_collection_keeps_public_username_pages(self):
        async def fake_read(client, url, platform=None):
            if "instagram.com/ada-example" in url:
                return {
                    "fetched": True,
                    "title": "Ada Example (@ada-example) • Instagram photos and videos",
                    "summary": "12 Followers - Ada Example (@ada-example) on Instagram: \"Builder\"",
                    "final_url": url,
                    "image_url": "https://images.example/ada.jpg",
                }
            if "tiktok.com/@ada-example" in url:
                return {
                    "fetched": True,
                    "title": "TikTok - Make Your Day",
                    "summary": None,
                    "final_url": url,
                }
            return {"fetched": True, "title": "X", "summary": None, "final_url": url}

        with patch.object(main, "read_public_page", side_effect=fake_read):
            profiles = await main.collect_public_social_profiles(
                {"username": "ada-example", "full_name": "Ada Example"},
                None,
                [],
                "ada@example.com",
            )

        self.assertEqual([profile["platform"] for profile in profiles], ["instagram"])
        self.assertEqual(profiles[0]["bio"], "Builder")
        self.assertEqual(profiles[0]["username"], "ada-example")

    async def test_huggingface_keeps_name_match_corroborated_by_company(self):
        async def handler(request):
            if request.url.path == "/api/quicksearch":
                return httpx.Response(
                    200,
                    json={
                        "users": [
                            {"user": "adahclguvi", "fullname": "Ada Example"},
                            {"user": "adaother", "fullname": "Ada Example"},
                        ]
                    },
                )
            if request.url.path == "/api/users/adahclguvi/overview":
                return httpx.Response(
                    200,
                    json={
                        "user": "adahclguvi",
                        "fullname": "Ada Example",
                        "createdAt": "2026-05-28T10:31:33.000Z",
                        "numFollowers": 0,
                        "numFollowing": 0,
                        "numModels": 1,
                        "numDatasets": 0,
                        "numSpaces": 0,
                        "avatarUrl": "/avatars/example.svg",
                    },
                )
            self.fail(f"Unexpected Hugging Face endpoint: {request.url.path}")

        transport = httpx.MockTransport(handler)
        original_client = main.httpx.AsyncClient

        def fake_client(*args, **kwargs):
            kwargs["transport"] = transport
            return original_client(*args, **kwargs)

        with patch.object(main.httpx, "AsyncClient", side_effect=fake_client):
            profiles = await main.collect_huggingface_profiles(
                {"username": "ada-example", "full_name": "Ada Example"},
                {"title": "Ada Example - HCL GUVI", "snippet": "Working at GUVI"},
            )

        self.assertEqual([profile["username"] for profile in profiles], ["adahclguvi"])
        self.assertEqual(profiles[0]["details"]["models"], 1)
        self.assertEqual(profiles[0]["matched_by"], "verified_fullname")

    def test_indexed_snippet_keeps_only_the_first_profile_chunk(self):
        snippet = (
            "I am a developer currently working at GUVI. My foundation is in core... "
            "Sangeetha played a pivotal role in a different project..."
        )
        self.assertEqual(
            main._clean_indexed_snippet(snippet),
            "I am a developer currently working at GUVI. My foundation is in core",
        )


class PublicProfileAndBreachTests(unittest.IsolatedAsyncioTestCase):
    def test_hkp_index_extracts_published_name_and_key_id(self):
        payload = "\n".join([
            "info:1:1",
            "pub:A1B2C3D4E5F60789:1:2048:1234567890::",
            "uid:Ada Example <ada@example.com>:1234567890::",
            "fpr:ABCDEF1234567890ABCDEF1234567890ABCDEF12",
        ])
        keys = main._parse_hkp_index(payload)
        self.assertEqual(keys[0]["key_id"], "A1B2C3D4E5F60789")
        self.assertEqual(keys[0]["names"], ["Ada Example"])
        self.assertEqual(keys[0]["fingerprint"], "ABCDEF1234567890ABCDEF1234567890ABCDEF12")

    async def test_public_key_reads_armored_response_and_index(self):
        async def handler(request):
            if request.url.path.startswith("/vks/v1/by-email/"):
                self.assertIn("ada%40example.com", str(request.url))
                return httpx.Response(
                    200,
                    text="-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmQENBexample\n-----END PGP PUBLIC KEY BLOCK-----\n",
                    headers={"content-type": "application/pgp-keys"},
                )
            if request.url.path == "/pks/lookup":
                return httpx.Response(
                    200,
                    text="info:1:1\npub:A1B2C3D4E5F60789:1:2048:1::\nuid:Ada Example <ada@example.com>:1::\n",
                )
            self.fail(f"Unexpected PGP endpoint: {request.url}")

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            result = await main.collect_public_key(client, "ada@example.com")

        self.assertTrue(result["found"])
        self.assertEqual(result["keys"][0]["names"], ["Ada Example"])
        self.assertEqual(result["keys"][0]["key_id"], "A1B2C3D4E5F60789")

    async def test_reddit_profile_uses_user_about_json_url(self):
        requested = []

        async def handler(request):
            requested.append(str(request.url))
            return httpx.Response(
                200,
                json={
                    "data": {
                        "created_utc": 1600000000,
                        "link_karma": 2,
                        "comment_karma": 3,
                        "icon_img": "",
                        "subreddit": {"public_description": "Public bio"},
                    }
                },
            )

        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            profile = await main.enrich_reddit_profile(
                client, "https://www.reddit.com/user/public_handle/", None
            )

        self.assertEqual(
            requested,
            ["https://www.reddit.com/user/public_handle/about.json"],
        )
        self.assertEqual(profile["bio"], "Public bio")
        self.assertEqual(profile["karma"], 5)

    async def test_hibp_reports_missing_api_key(self):
        with patch.object(main, "HIBP_API_KEY", None):
            async with httpx.AsyncClient() as client:
                result = await main.collect_hibp_breaches(client, "ada@example.com")
        self.assertEqual(result["status"], "not_configured")
        self.assertEqual(result["breaches"], [])

    async def test_hibp_returns_breach_metadata_without_secret_values(self):
        async def handler(request):
            self.assertEqual(request.headers["hibp-api-key"], "test-hibp-key")
            self.assertIn("/breachedaccount/ada%40example.com", str(request.url))
            return httpx.Response(
                200,
                json=[
                    {
                        "Name": "ExampleBreach",
                        "Title": "Example Breach",
                        "Domain": "example.com",
                        "BreachDate": "2020-01-02",
                        "AddedDate": "2020-02-03T00:00:00Z",
                        "PwnCount": 12,
                        "DataClasses": ["Email addresses", "Passwords"],
                        "Description": "<p>Example incident.</p>",
                        "IsVerified": True,
                        "IsSensitive": False,
                    }
                ],
            )

        with patch.object(main, "HIBP_API_KEY", "test-hibp-key"):
            async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
                result = await main.collect_hibp_breaches(client, "ada@example.com")

        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["breaches"][0]["title"], "Example Breach")
        self.assertEqual(result["breaches"][0]["data_classes"], ["Email addresses", "Passwords"])
        self.assertEqual(result["breaches"][0]["description"], "Example incident.")
        self.assertNotIn("password", result["breaches"][0])
        self.assertNotIn("passwords", result["breaches"][0])


if __name__ == "__main__":
    unittest.main()

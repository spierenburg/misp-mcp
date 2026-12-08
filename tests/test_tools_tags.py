"""Tests for tag and taxonomy tools."""

import json
import time

import pytest

from misp_mcp.tools.tags import _name_matches


SAMPLE_TAGS = {
    "Tag": [
        {"id": "1", "name": "tlp:white"},
        {"id": "2", "name": "tlp:green"},
    ]
}

# Shape of a real tags/search reply: a non-strict name
# also matches galaxy tags through cluster values.
SAMPLE_TAG_SEARCH = [
    {"Tag": {"id": "6210", "name": "APT28"}},
    {
        "Tag": {
            "id": "10507",
            "name": 'misp-galaxy:threat-actor="APT28"',
        },
        "GalaxyCluster": {"value": "APT28"},
    },
]


# The last entry is a galaxy tag MISP matched through a
# cluster synonym; its own name does not contain "tlp".
SAMPLE_WILDCARD_SEARCH = [
    {"Tag": {"id": "9903", "name": "tlp:white"}},
    {"Tag": {"id": "11505", "name": 'cossi:TLP="white"'}},
    {
        "Tag": {"id": "4242", "name": 'misp-galaxy:tool="X"'},
        "GalaxyCluster": {"value": "X"},
    },
]


# A galaxy tag as MISP 2.5 returns it: the cluster comes
# with its meta and relations, which dominate the size.
FULL_CLUSTER_TAG = {
    "Tag": {
        "id": "10507",
        "name": 'misp-galaxy:threat-actor="APT28"',
    },
    "GalaxyCluster": {
        "id": "29585",
        "uuid": "5b4ee3ea-eee3-4c8e-8323-85ae32658754",
        "galaxy_id": "97",
        "type": "threat-actor",
        "value": "APT28",
        "tag_name": 'misp-galaxy:threat-actor="APT28"',
        "description": "x" * 500,
        "meta": {
            "synonyms": ["Sofacy", "Fancy Bear"],
            "refs": ["https://example.org/apt28"],
            "country": ["RU"],
        },
        "GalaxyClusterRelation": [{"id": str(i)} for i in range(50)],
        "TargetingClusterRelation": [{"id": "1"}],
        "Galaxy": {"id": "97", "name": "Threat Actor"},
        "Org": {"id": "0"},
        "Orgc": {"id": "0"},
    },
}

TRIMMED_CLUSTER = {
    "id": "29585",
    "uuid": "5b4ee3ea-eee3-4c8e-8323-85ae32658754",
    "galaxy_id": "97",
    "type": "threat-actor",
    "value": "APT28",
    "meta": {"synonyms": ["Sofacy", "Fancy Bear"]},
}


def _payloads(result):
    return [json.loads(c.text) for c in result]


@pytest.mark.parametrize(
    ("name", "pattern", "expected"),
    [
        ("tlp:white", "tlp:white", True),
        ("tlp:white", "TLP:WHITE", True),
        ("tlp:white", "tlp", False),
        ("tlp:white", "tlp%", True),
        ("tlp:white", "%white", True),
        ("tlp:white", "%:%", True),
        ("tlp:white", "%x%", False),
        ("tlp:white", "%", True),
        ("abb", "ab%b", True),
        ("ab", "ab%b", False),
        ("a-b-c", "a%%c", True),
        ("acb", "a%b%c", False),
    ],
)
def test_name_matches(name, pattern, expected):
    assert _name_matches(name, pattern) is expected


def test_name_matches_is_linear_on_many_wildcards():
    """A regex translation backtracks exponentially here."""
    start = time.perf_counter()
    assert not _name_matches("a" * 255, "%a" * 30 + "%b")
    assert time.perf_counter() - start < 0.5

SAMPLE_TAXONOMIES = [
    {"Taxonomy": {"id": "1", "namespace": "tlp"}},
    {
        "Taxonomy": {
            "id": "2",
            "namespace": "admiralty-scale",
        }
    },
]

SAMPLE_TAXONOMY = {
    "Taxonomy": {
        "id": "1",
        "namespace": "tlp",
        "description": "Traffic Light Protocol",
        "entries": [
            {"tag": "tlp:white", "expanded": "White"},
            {"tag": "tlp:green", "expanded": "Green"},
        ],
    }
}


class TestSearchTags:
    @pytest.mark.asyncio
    async def test_search_by_name(
        self, mcp_server, mock_pymisp
    ):
        mock_pymisp.search_tags.return_value = SAMPLE_TAGS
        await mcp_server.call_tool(
            "search_tags", {"tagname": "tlp"}
        )
        mock_pymisp.search_tags.assert_called_once_with(
            tagname="tlp",
            strict_tagname=False,
            pythonify=False,
        )

    @pytest.mark.asyncio
    async def test_strict_does_not_send_strict_flag(
        self, mcp_server, mock_pymisp
    ):
        mock_pymisp.search_tags.return_value = (
            SAMPLE_TAG_SEARCH
        )
        await mcp_server.call_tool(
            "search_tags",
            {"tagname": "APT28", "strict": True},
        )
        call_kwargs = (
            mock_pymisp.search_tags.call_args[1]
        )
        assert call_kwargs["strict_tagname"] is False

    @pytest.mark.asyncio
    async def test_strict_keeps_only_exact_name(
        self, mcp_server, mock_pymisp
    ):
        mock_pymisp.search_tags.return_value = (
            SAMPLE_TAG_SEARCH
        )
        result = await mcp_server.call_tool(
            "search_tags",
            {"tagname": "APT28", "strict": True},
        )
        assert _payloads(result) == [SAMPLE_TAG_SEARCH[0]]

    @pytest.mark.asyncio
    async def test_non_strict_returns_all_matches(
        self, mcp_server, mock_pymisp
    ):
        mock_pymisp.search_tags.return_value = (
            SAMPLE_TAG_SEARCH
        )
        result = await mcp_server.call_tool(
            "search_tags", {"tagname": "APT28"}
        )
        assert _payloads(result) == SAMPLE_TAG_SEARCH

    @pytest.mark.asyncio
    async def test_strict_ignores_case(
        self, mcp_server, mock_pymisp
    ):
        tag = {"Tag": {"id": "9903", "name": "tlp:white"}}
        mock_pymisp.search_tags.return_value = [tag]
        result = await mcp_server.call_tool(
            "search_tags",
            {"tagname": "TLP:WHITE", "strict": True},
        )
        assert _payloads(result) == [tag]

    @pytest.mark.asyncio
    async def test_strict_with_wildcard_keeps_matching_names(
        self, mcp_server, mock_pymisp
    ):
        mock_pymisp.search_tags.return_value = (
            SAMPLE_WILDCARD_SEARCH
        )
        result = await mcp_server.call_tool(
            "search_tags",
            {"tagname": "%tlp%", "strict": True},
        )
        assert _payloads(result) == SAMPLE_WILDCARD_SEARCH[:2]

    @pytest.mark.asyncio
    async def test_strict_error_passes_through(
        self, mcp_server, mock_pymisp
    ):
        error = {"errors": [403, {"message": "Forbidden"}]}
        mock_pymisp.search_tags.return_value = error
        result = await mcp_server.call_tool(
            "search_tags",
            {"tagname": "APT28", "strict": True},
        )
        assert _payloads(result) == [error]

    @pytest.mark.asyncio
    async def test_galaxy_cluster_is_trimmed(
        self, mcp_server, mock_pymisp
    ):
        mock_pymisp.search_tags.return_value = [
            {"Tag": {"id": "6210", "name": "APT28"}},
            FULL_CLUSTER_TAG,
        ]
        result = await mcp_server.call_tool(
            "search_tags", {"tagname": "APT28"}
        )
        assert _payloads(result) == [
            {"Tag": {"id": "6210", "name": "APT28"}},
            {
                "Tag": FULL_CLUSTER_TAG["Tag"],
                "GalaxyCluster": TRIMMED_CLUSTER,
            },
        ]

    @pytest.mark.asyncio
    async def test_strict_match_cluster_is_trimmed(
        self, mcp_server, mock_pymisp
    ):
        mock_pymisp.search_tags.return_value = [
            FULL_CLUSTER_TAG
        ]
        result = await mcp_server.call_tool(
            "search_tags",
            {"tagname": "%apt28%", "strict": True},
        )
        assert _payloads(result) == [
            {
                "Tag": FULL_CLUSTER_TAG["Tag"],
                "GalaxyCluster": TRIMMED_CLUSTER,
            }
        ]

    @pytest.mark.parametrize(
        "meta", [None, {}, {"refs": ["x"]}, {"synonyms": []}]
    )
    @pytest.mark.asyncio
    async def test_cluster_without_synonyms_has_no_meta(
        self, mcp_server, mock_pymisp, meta
    ):
        cluster = {"id": "1", "value": "X"}
        if meta is not None:
            cluster["meta"] = meta
        mock_pymisp.search_tags.return_value = [
            {"Tag": {"id": "4242"}, "GalaxyCluster": cluster}
        ]
        result = await mcp_server.call_tool(
            "search_tags", {"tagname": "X"}
        )
        assert _payloads(result) == [
            {
                "Tag": {"id": "4242"},
                "GalaxyCluster": {"id": "1", "value": "X"},
            }
        ]

    @pytest.mark.asyncio
    async def test_trim_leaves_reply_unmodified(
        self, mcp_server, mock_pymisp
    ):
        reply = [FULL_CLUSTER_TAG]
        mock_pymisp.search_tags.return_value = reply
        await mcp_server.call_tool(
            "search_tags", {"tagname": "APT28"}
        )
        assert "meta" in reply[0]["GalaxyCluster"]

    @pytest.mark.asyncio
    async def test_non_strict_error_passes_through(
        self, mcp_server, mock_pymisp
    ):
        error = {"errors": [403, {"message": "Forbidden"}]}
        mock_pymisp.search_tags.return_value = error
        result = await mcp_server.call_tool(
            "search_tags", {"tagname": "APT28"}
        )
        assert _payloads(result) == [error]


class TestListTaxonomies:
    @pytest.mark.asyncio
    async def test_returns_list(
        self, mcp_server, mock_pymisp
    ):
        mock_pymisp.taxonomies.return_value = (
            SAMPLE_TAXONOMIES
        )
        result = await mcp_server.call_tool(
            "list_taxonomies", {}
        )
        mock_pymisp.taxonomies.assert_called_once_with(
            pythonify=False
        )

    @pytest.mark.asyncio
    async def test_wraps_single_result(
        self, mcp_server, mock_pymisp
    ):
        mock_pymisp.taxonomies.return_value = (
            SAMPLE_TAXONOMIES[0]
        )
        result = await mcp_server.call_tool(
            "list_taxonomies", {}
        )
        assert len(result) > 0


class TestGetTaxonomy:
    @pytest.mark.asyncio
    async def test_get_by_id(
        self, mcp_server, mock_pymisp
    ):
        mock_pymisp.get_taxonomy.return_value = (
            SAMPLE_TAXONOMY
        )
        await mcp_server.call_tool(
            "get_taxonomy", {"taxonomy_id": 1}
        )
        mock_pymisp.get_taxonomy.assert_called_once_with(
            1, pythonify=False
        )

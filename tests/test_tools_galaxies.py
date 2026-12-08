"""Tests for galaxy tools."""

import json
from unittest.mock import MagicMock

import pytest
from pymisp import PyMISP


SAMPLE_GALAXY = {
    "Galaxy": {
        "id": "1",
        "name": "Threat Actor",
        "type": "threat-actor",
        "description": "Known threat actors",
    }
}

SAMPLE_CLUSTER = {
    "GalaxyCluster": {
        "id": "100",
        "value": "APT28",
        "description": "Fancy Bear",
        "galaxy_id": "1",
    }
}


SAMPLE_GALAXY_WITH_CLUSTERS = {
    **SAMPLE_GALAXY,
    "GalaxyCluster": [SAMPLE_CLUSTER["GalaxyCluster"]],
}


def _payloads(result):
    return [json.loads(c.text) for c in result]


class TestSearchGalaxies:
    @pytest.mark.asyncio
    async def test_search(
        self, mcp_server, mock_pymisp
    ):
        mock_pymisp.search_galaxy.return_value = (
            SAMPLE_GALAXY
        )
        await mcp_server.call_tool(
            "search_galaxies", {"value": "threat actor"}
        )
        mock_pymisp.search_galaxy.assert_called_once_with(
            value="threat actor",
            withCluster=False,
            pythonify=False,
        )

    @pytest.mark.asyncio
    async def test_search_with_clusters(
        self, mcp_server, mock_pymisp
    ):
        mock_pymisp.search_galaxy.return_value = (
            SAMPLE_GALAXY
        )
        await mcp_server.call_tool(
            "search_galaxies",
            {"value": "threat", "with_clusters": True},
        )
        call_kwargs = (
            mock_pymisp.search_galaxy.call_args[1]
        )
        assert call_kwargs["withCluster"] is True


class TestGetGalaxy:
    @pytest.mark.asyncio
    async def test_get_by_id(
        self, mcp_server, mock_pymisp
    ):
        mock_pymisp.get_galaxy.return_value = (
            SAMPLE_GALAXY
        )
        await mcp_server.call_tool(
            "get_galaxy", {"galaxy_id": 1}
        )
        mock_pymisp.get_galaxy.assert_called_once_with(
            1, pythonify=False
        )

    @pytest.mark.asyncio
    async def test_default_omits_clusters(
        self, mcp_server, mock_pymisp
    ):
        mock_pymisp.get_galaxy.return_value = dict(
            SAMPLE_GALAXY_WITH_CLUSTERS
        )
        result = await mcp_server.call_tool(
            "get_galaxy", {"galaxy_id": 1}
        )
        [payload] = _payloads(result)
        assert "GalaxyCluster" not in payload
        assert payload["Galaxy"]["id"] == "1"

    @pytest.mark.asyncio
    async def test_with_clusters_keeps_them(
        self, mcp_server, mock_pymisp
    ):
        mock_pymisp.get_galaxy.return_value = dict(
            SAMPLE_GALAXY_WITH_CLUSTERS
        )
        result = await mcp_server.call_tool(
            "get_galaxy",
            {"galaxy_id": 1, "with_clusters": True},
        )
        [payload] = _payloads(result)
        assert payload["GalaxyCluster"][0]["value"] == "APT28"

    @pytest.mark.asyncio
    async def test_error_passes_through(
        self, mcp_server, mock_pymisp
    ):
        error = {"errors": [404, {"message": "Invalid galaxy"}]}
        mock_pymisp.get_galaxy.return_value = error
        result = await mcp_server.call_tool(
            "get_galaxy", {"galaxy_id": 999}
        )
        assert _payloads(result) == [error]


class TestSearchGalaxyClusters:
    @pytest.mark.asyncio
    async def test_search_clusters(
        self, mcp_server, mock_pymisp
    ):
        mock_pymisp.search_galaxy_clusters.return_value = (
            SAMPLE_CLUSTER
        )
        await mcp_server.call_tool(
            "search_galaxy_clusters",
            {"galaxy_id": 1, "search_term": "APT28"},
        )
        mock_pymisp.search_galaxy_clusters.assert_called_once_with(
            galaxy=1,
            searchall="APT28",
            context="all",
            pythonify=False,
        )

    @pytest.mark.asyncio
    async def test_default_context_passes_pymisp_validation(
        self, mcp_server, mock_pymisp
    ):
        """Drive the real PyMISP method: it rejects any
        context outside its allow-list before sending."""
        internals = MagicMock()
        internals.global_pythonify = False
        internals._check_json_response.return_value = (
            SAMPLE_CLUSTER
        )
        mock_pymisp.search_galaxy_clusters.side_effect = (
            lambda **kwargs: PyMISP.search_galaxy_clusters(
                internals, **kwargs
            )
        )
        await mcp_server.call_tool(
            "search_galaxy_clusters",
            {"galaxy_id": 1, "search_term": "APT28"},
        )
        internals._prepare_request.assert_called_once()

    @pytest.mark.asyncio
    async def test_search_without_term(
        self, mcp_server, mock_pymisp
    ):
        mock_pymisp.search_galaxy_clusters.return_value = (
            []
        )
        await mcp_server.call_tool(
            "search_galaxy_clusters", {"galaxy_id": 1}
        )
        call_kwargs = (
            mock_pymisp.search_galaxy_clusters.call_args[1]
        )
        assert call_kwargs["searchall"] is None

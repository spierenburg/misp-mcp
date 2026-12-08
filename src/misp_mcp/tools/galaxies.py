"""Galaxy and galaxy cluster tools."""


def register(mcp, get_client):
    """Register galaxy tools."""

    @mcp.tool()
    def search_galaxies(
        value: str,
        with_clusters: bool = False,
    ) -> dict:
        """Search MISP galaxies by name or description.

        Galaxies are knowledge bases of threat actors,
        malware, attack techniques (MITRE ATT&CK), tools,
        and other threat intelligence concepts.

        Args:
            value: Text to search for in galaxy names and
                descriptions
            with_clusters: Include cluster data in results
        """
        client = get_client()
        result = client.search_galaxy(
            value=value,
            withCluster=with_clusters,
            pythonify=False,
        )
        return result

    @mcp.tool()
    def get_galaxy(
        galaxy_id: int,
        with_clusters: bool = False,
    ) -> dict:
        """Get a specific galaxy, optionally with its clusters.

        Returns the galaxy definition. Clusters are left out
        unless requested: large galaxies hold hundreds of
        them (the threat-actor galaxy is several MB). To find
        specific entries, use search_galaxy_clusters.

        Args:
            galaxy_id: The galaxy ID to retrieve
            with_clusters: Include every cluster (default
                False)
        """
        client = get_client()
        # galaxies/view always returns every cluster, and
        # PyMISP's withCluster only filters pythonified
        # results, so the clusters are dropped here.
        result = client.get_galaxy(
            galaxy_id, pythonify=False
        )
        if not with_clusters and isinstance(result, dict):
            result.pop("GalaxyCluster", None)
        return result

    @mcp.tool()
    def search_galaxy_clusters(
        galaxy_id: int,
        search_term: str | None = None,
        context: str = "all",
    ) -> dict:
        """Search clusters within a specific galaxy.

        Clusters are individual entries in a galaxy, e.g.
        specific threat actors, malware families, or ATT&CK
        techniques.

        Args:
            galaxy_id: The galaxy ID to search within
            search_term: Text to search for in cluster names,
                descriptions, and synonyms
            context: Which clusters to search: all,
                default, custom, org, orgc or deleted
                (default all)
        """
        client = get_client()
        result = client.search_galaxy_clusters(
            galaxy=galaxy_id,
            searchall=search_term,
            context=context,
            pythonify=False,
        )
        return result

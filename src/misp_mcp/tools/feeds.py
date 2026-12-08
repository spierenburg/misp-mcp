"""Feed tools."""


def register(mcp, get_client):
    """Register feed tools."""

    @mcp.tool()
    def search_feeds(
        value: str | None = None,
    ) -> list[dict]:
        """List MISP feeds, or find the cached feeds that
        contain an indicator.

        Feeds are external sources of threat intelligence
        that MISP can pull data from (OSINT feeds, commercial
        feeds, other MISP instances).

        Without a value, lists every configured feed. With a
        value, searches the feed caches and returns the
        feeds whose cached data contains it.

        Args:
            value: Indicator to look up in the feed caches
                (IP, domain, hash, URL); not a feed name
        """
        client = get_client()
        if value:
            result = client.search_feeds(
                value=value, pythonify=False
            )
        else:
            result = client.feeds(pythonify=False)
        if isinstance(result, list):
            return result
        return [result]

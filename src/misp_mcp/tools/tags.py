"""Tag and taxonomy tools."""


def _name_matches(name: str, pattern: str) -> bool:
    """Match a tag name the way MISP's tag search does:
    case-insensitive, with % wildcards. MISP also treats _
    as a one-character wildcard; that is not handled here.
    It never backtracks, so an untrusted pattern cannot
    stall it."""
    name = name.casefold()
    first, *rest = pattern.casefold().split("%")
    if not rest:
        return name == first
    *middle, last = rest
    end = len(name) - len(last)
    if not name.startswith(first) or not name.endswith(last):
        return False
    pos = len(first)
    if pos > end:
        return False
    for part in middle:
        pos = name.find(part, pos, end)
        if pos < 0:
            return False
        pos += len(part)
    return True


# MISP embeds the whole cluster in every galaxy tag it
# returns, relations and meta included: one ATT&CK
# intrusion set alone is over 300 KB.
_CLUSTER_FIELDS = ("id", "uuid", "galaxy_id", "type", "value")


def _trim_cluster(tag):
    cluster = (
        tag.get("GalaxyCluster") if isinstance(tag, dict) else None
    )
    if not isinstance(cluster, dict):
        return tag
    short = {k: cluster[k] for k in _CLUSTER_FIELDS if k in cluster}
    # Synonyms show why a non-strict search matched the tag.
    meta = cluster.get("meta")
    if isinstance(meta, dict) and meta.get("synonyms"):
        short["meta"] = {"synonyms": meta["synonyms"]}
    return {**tag, "GalaxyCluster": short}


def register(mcp, get_client):
    """Register tag and taxonomy tools."""

    @mcp.tool()
    def search_tags(
        tagname: str,
        strict: bool = False,
    ) -> dict:
        """Search MISP tags by name.

        Tags are used to classify and filter events and
        attributes. Common tag formats include taxonomies
        (tlp:white), galaxies (misp-galaxy:threat-actor=
        "APT28"), and custom tags.

        The name is matched in full, ignoring case, unless
        it contains % wildcards: "tlp" finds nothing,
        "%tlp%" finds every tag containing "tlp". MISP also
        returns galaxy tags whose cluster value or synonym
        matches the name.

        A galaxy tag carries a short GalaxyCluster: id, uuid,
        galaxy_id, type, value and meta.synonyms. For the
        full entry, call search_galaxy_clusters with that
        galaxy_id and value.

        Args:
            tagname: Tag name; use % wildcards for a
                partial match
            strict: Only return tags whose own name matches
                tagname, dropping galaxy tags matched by
                cluster value or synonym
        """
        client = get_client()
        # MISP 2.5 matches a tag named "1" when
        # strict_tagname is true, so strict is applied here.
        result = client.search_tags(
            tagname=tagname,
            strict_tagname=False,
            pythonify=False,
        )
        if not isinstance(result, list):
            return result
        if strict:
            result = [
                t
                for t in result
                if _name_matches(
                    t.get("Tag", {}).get("name") or "", tagname
                )
            ]
        return [_trim_cluster(t) for t in result]

    @mcp.tool()
    def list_taxonomies() -> list[dict]:
        """List all available MISP taxonomies.

        Taxonomies provide standardised tag vocabularies for
        classifying threat intelligence (e.g. TLP, admiralty
        scale, kill chain, CIRCL taxonomy).
        """
        client = get_client()
        result = client.taxonomies(pythonify=False)
        if isinstance(result, list):
            return result
        return [result]

    @mcp.tool()
    def get_taxonomy(taxonomy_id: int) -> dict:
        """Get a specific taxonomy with all its entries.

        Returns the full taxonomy including all predicates
        and values that can be used as tags.

        Args:
            taxonomy_id: The taxonomy ID to retrieve
        """
        client = get_client()
        result = client.get_taxonomy(
            taxonomy_id, pythonify=False
        )
        return result

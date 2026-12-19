package com.otilm.core.cbom.asset.identity;

import com.fasterxml.jackson.databind.JsonNode;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;

record CbomComponentWalk(List<JsonNode> components, boolean depthLimitReached) {

    /**
     * How deep a component tree may nest before the walk stops descending.
     *
     * <p>
     * Set to match the JSON parser's own default nesting limit, and that is the point: the parser refuses a document
     * nested deeper than this before the walker ever sees it, so nothing that parses can be truncated here. A tighter
     * bound would silently drop real assets out of a document the parser accepted, which is data loss dressed as
     * robustness -- measured the hard way, with a bound of 64 that would have discarded everything below it.
     *
     * <p>
     * The walk is iterative regardless, so depth costs heap rather than stack. {@code components} nests arbitrarily in
     * both schema versions, and a recursive descent over a deep document would exhaust the stack and take the whole
     * ingest with it -- a denial of service costing one small file.
     */
    private static final int MAX_DEPTH = 1000;

    /**
     * Every component in the tree, in document order, without recursing.
     *
     * <p>
     * An explicit stack rather than a recursive descent: see {@link #MAX_DEPTH}. The children of a component are pushed
     * in reverse so they pop in document order -- depth first, the components nested in one before its next sibling.
     * How an asset is keyed does not depend on that order; the order of the refs folded into it does.
     */
    static CbomComponentWalk read(JsonNode document) {
        List<JsonNode> found = new ArrayList<>();
        Deque<Entry> pending = new ArrayDeque<>();
        pushChildren(document.get("components"), 1, pending);
        boolean depthLimitReached = false;
        while (!pending.isEmpty()) {
            Entry entry = pending.pop();
            found.add(entry.component());
            if (entry.depth() >= MAX_DEPTH) {
                depthLimitReached = true;
                continue;
            }
            pushChildren(entry.component().get("components"), entry.depth() + 1, pending);
        }
        return new CbomComponentWalk(found, depthLimitReached);
    }

    private static void pushChildren(JsonNode components, int depth, Deque<Entry> pending) {
        if (components == null || !components.isArray()) {
            return;
        }
        for (int index = components.size() - 1; index >= 0; index--) {
            JsonNode child = components.get(index);
            if (child.isObject()) {
                pending.push(new Entry(child, depth));
            }
        }
    }

    private record Entry(JsonNode component, int depth) {
    }
}

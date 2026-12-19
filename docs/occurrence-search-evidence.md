# Crypto asset occurrence search

Core reads search evidence from the exact CBOM revision. Asset identity and merged crypto properties follow their existing rules.

| Search field | Attributed evidence |
| --- | --- |
| Application | The name of an application subject in `metadata.component`. |
| Producer host | For CBOM Lens, the document identifies the tool as `CBOM-Lens`. An asset occurrence with origin kind `file` or `network` supplies an `additionalContext.origin.source` value that matches one of the hostnames or IP addresses declared as `cbom-lens:source:id` in `metadata.properties`. Matching is case-insensitive. |
| Service | A declared CycloneDX service has an endpoint URI that matches the asset occurrence's location after location sanitization. When multiple services declare the same endpoint, a CBOM Lens network occurrence can disambiguate by its structured `additionalContext.serviceRef`, provided it identifies one of those services. This works even when the document omits producer-host IDs. |
| Port | The occurrence's network URI gives an explicit port between 1 and 65535. A URI can support port search even if the producer gave the corresponding service no name. |

An application subject belongs to the revision. Host, service and port belong to individual occurrences. Tool names, certificate subjects, remote endpoint hosts and unfamiliar namespaced properties do not supply producer-host evidence. Core projects the recognized Lens fields above and discards `additionalContext` from stored occurrence evidence. Missing, invalid and ambiguous values stay unknown. Queries with both service and port apply both filters to the same observation.

The four occurrence search filters, their suggested values, matching-source previews, and the application and observation fields on asset source details require CBOM List and Detail access to the same supporting revision. Access to the corresponding Crypto Assets operation is also required.

When an observation falls beyond the general evidence cap, its search row can still point to the exact CBOM revision, component reference when available, and zero-based occurrence index. Search stores the sanitized location and the mapped values. Location sanitization removes URI user information, query text and fragments.

Core indexes the first 1,024 attributable observations in document order per asset and CBOM revision. It logs a warning once per ingest attempt when sources exceed that limit. The reported occurrence count still covers the full input, and the original CBOM revision remains available for positions beyond the search limit.

On upgrade, the asset sync backlog re-reads current contributing revisions. Fields appear as those revisions are reprocessed. A deployment upgrading from an earlier writer should complete the writer rollout before running the backlog on those revisions.

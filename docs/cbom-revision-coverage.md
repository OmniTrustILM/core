# CBOM revision coverage

Core ingests observations from each accepted CycloneDX revision and records their original CBOM UUID and version.
A superseded report's observations stay visible as revision evidence. A subsequent observation of the same asset at the
same position (location, line, offset and symbol) makes the earlier observation historical. An asset reported without
a usable location retains an asset-level sighting that cannot be confirmed removed by a location declaration. An omitted observation remains unverified until explicitly
covered. Unverified evidence contributes zero to the current source and occurrence counts.

A producer can attest full coverage of individual locations in a CycloneDX `metadata.properties` entry (or a top-level
`properties` entry). Set `name` to `otilm:cbom:coverage:v1` and encode the declaration object as the property value
string. This decoded value declares complete coverage of one listener.

```json
{"scopes":[{"location":"tcp://127.0.0.1:50051","outcome":"complete"}]}
```

By declaring `complete`, the producer attests that it inspected the exact location for all previously reportable
asset types. Use the same literal location as the CycloneDX occurrence. Core accepts individual TCP endpoints with a
port and absolute `filesystem:///` locations. Scope prefixes, port ranges and broad source or composition
declarations do not establish coverage of individual locations. A producer can also report `partial`, `failed`,
`excluded` or `unknown`. An unsupported, missing, ambiguous or incomplete claim leaves an omitted observation
unverified. A detected omission at an exactly covered location is exposed as confirmed removal.

Core displays recognized CBOM Lens source outcomes such as failed loopback collection. An aggregate Lens source
cannot affirm coverage of individual locations. When an incomplete Lens source could cover the same location as an
exact complete declaration, Core reports that location's coverage as unknown. A failed loopback source can overlap a
loopback endpoint or a hostname whose address is unknown. A literal non-loopback address and a filesystem location
are outside that scope.

Deleting the revision that confirmed a removal returns the earlier evidence to unverified. An older revision's raw
CBOM remains available through its own detail route and authorization.

## Certificate identities from older revisions

Core normalizes the CycloneDX certificate fingerprint and component hashes into the same certificate content identity.
It checks the standard certificate fingerprint first, the preferred component hash next, then the
`cdx:crypto:fingerprint` property on the certificate component. The property must contain the full certificate DER
SHA-256 as 64 hexadecimal characters. Case and surrounding whitespace are normalized. Contradictory repeats of the
property are ignored. A standard SHA-256 claim takes precedence over the property, even if the standard claim is
refuted. The fingerprint is evidence supplied by the CBOM producer.

If the same certificate already has two inventory UUIDs, regenerate each CBOM currently contributing the older
distinguished-name identity. Keep its `serialNumber`, increment `version`, and include the verified certificate DER
SHA-256. Upload the new revision to CBOM Repository and run the Core CBOM sync. Compare the contributed certificate
UUID and occurrences on the new revision with those on the other current CBOM. The existing digest-keyed certificate
keeps its UUID. Earlier sightings under the old identity remain available as unverified revision evidence. A sync of
the original, already-synced revision leaves its existing contribution in place.

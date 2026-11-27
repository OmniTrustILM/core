Card verifiable certificates and requests for the CVC handler tests, issued by a throwaway lab authority. They are test
material only.

- Chain on P-256: `cvca` (SEILMCVCA00001, self-signed), `dv` (SEILMDV00001), `terminal-00001`, `terminal-00002`.
- `terminal-p384-00005` has a P-384 key under the P-256 chain.
- `request-00001` is a plain request of terminal 00001, `request-authenticated-00004` an authenticated request
  of holder 00004 whose outer signature was made with the key of `terminal-00002`, `request-p384-00005` a P-384 request.
- Rollover: `rollover-old-cvca` (SEILMRCVCA00001), `rollover-new-cvca` (SEILMRCVCA00002), `rollover-link`
  (holder 00002, authority 00001, signed with the old key) and `link-same-reference`, a link certificate made without
  changing the reference first (holder and authority both SEILMRCVCA00001, a new key).

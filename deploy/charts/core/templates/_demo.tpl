{{/*
The test CA and the certificate of the test administrator. Their private keys are public, so they are only for demos and
development. The ILM chart takes the certificates in use from core.trustedCertificates and core.adminCertificate.
*/}}
{{- define "core.demo.rootCa" -}}
-----BEGIN CERTIFICATE-----
MIIFdjCCA16gAwIBAgIUSpLD/+gTWhMxIlMog2Bdlm3CDjQwDQYJKoZIhvcNAQEN
BQAwGDEWMBQGA1UEAwwNRHVtbXkgUm9vdCBDQTAgFw0yNjA0MjAxNDQxMDNaGA8y
MDUxMDQxNDE0NDEwM1owGDEWMBQGA1UEAwwNRHVtbXkgUm9vdCBDQTCCAiIwDQYJ
KoZIhvcNAQEBBQADggIPADCCAgoCggIBALu82xB7+7evVXmTSCpDmNuExm+strHU
yMIswiA4q+9rUrWrMJhsTcpkU7VzRvdx0SXlW3KpIX2leK9rhXGs4YwfP2Cx8K4g
H0vwh7APrb55oDj25KqvAc8SOAlCasS6DNh2opRYDJsbTD5W8QnM8lW55fx8ORTK
aRXo+Kc4ZM3ncADOQ5WmMmzFb/ZhW502N0PDiKjRM3DmRS+DrkonO2JAiznOpp6N
EaYcNKPorVf/xb6gv2ieDNoUz1cad+oCQXlk1UI1Z+CAOXkQ5NExR3YZlQQZBCQV
P4GSoSEhGCyGZXQQ9Kb9Zii0cbgmWIiWS+Uj6xnC6TxIMARd/d0Aaqal5eFaflhB
HOVEe+kJkN4YAq8P6ozWqgmv4XADQ9X09/q9/QnxdnGqMrY3xsPysrhy9XVk9Ogu
b9MFN8nXUhNc3B7Fe7BAzHdG7ZOdVpqjELpVIBADQE6UmrBQLU1HieN+tNdMvyVh
ijMjZ+iF8gGyLic1P/rZpnSOzReImw4KxiXzUXj2ZdDjifRIWuivL9aGZvoVP0jz
OJ77s4jK8Y22F3H/7YFqhoQPG6dJKMJjY83cOZpr/cnht6cxW2xcgqZBjwEqwycl
KuWS9H3vOVh2qTvwc4Zmjx/CGLJtxT22Fu9YKqJofClfosnTseTEZvFlO90M7Iy8
oLCC34VqerHZAgMBAAGjgbUwgbIwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8E
BAMCAQYwHQYDVR0OBBYEFKrDVRKMwNLPigRWgvEnfgyfERiyMB8GA1UdIwQYMBaA
FKrDVRKMwNLPigRWgvEnfgyfERiyME8GA1UdIARIMEYwRAYEVR0gADA8MDoGCCsG
AQUFBwICMC4MLFRoaXMgaXMgYSBkdW1teSBSb290IENBIGZvciB0ZXN0aW5nIHB1
cnBvc2VzMA0GCSqGSIb3DQEBDQUAA4ICAQCqKLK+io8TRYILObQNAhOwRWEgkO7N
Tv4HioeJYl7zuEiAli/0RgaLIL4AVzfupDx+UyATXBC+S8iFVN4d9Q1LpozSUKB9
GlwJ2Idti5aCUb8lR2+NhN4tUWCrA821PZYSSuybJrTvX5DArGxzGxKop3lesqgp
i2AT+qhkmRhi8epOfU/hNuWPi4vqa52W544Ory/44PEgLMg/Vb1LvkOZElSDQ0fb
UYrW/TkjYotj9ImMRfcJC/G+m8fNH8w8e4pfajqquD/SvmkWuxwlBtoTOCMVFBjF
pqY/KRhTcmHb4pTCiOWzKkOzII82tWMFOX8F7n5YZuIO48Zw84PoVUHUr5jCaLvo
0DlBeqJ4yWDSLtTvEAwTD7F+ScAxgxQI+NyE5M8nuoAuqmsk0b6ZwdgTLrlN1LGU
BTYWRoZN9x1PKU+55edvmiLse/XjwlebpRTFrXWo05l/03JFhlyEB5f+2ZhESJwN
mWLiDwNqpF0WkgnkhqmP7qI6zbGkFINfAka5ovTGvh+u4aENxlH8MD8ZfbulR8rM
X5gZcUotqr4RnubuqUxdyH4XS0IHAq8r6SftIhyI/kVc9RiM6sfq7Bni57b9BWEm
lpEB7CBRaCQ9noakoXp/G4XWuGgpOoy9SQG3xYhlC7Cp3CrtjixCmrYfrssGOjvx
5jpC0vE01lJDVA==
-----END CERTIFICATE-----
{{ end -}}

{{- define "core.demo.adminCertificate" -}}
-----BEGIN CERTIFICATE-----
MIIEmDCCAoCgAwIBAgIUSpLD/+gTWhMxIlMog2Bdlm3CDjUwDQYJKoZIhvcNAQEN
BQAwGDEWMBQGA1UEAwwNRHVtbXkgUm9vdCBDQTAeFw0yNjA0MjAxNDQyMTdaFw00
NjA0MTUxNDQyMTdaMBgxFjAUBgNVBAMMDUFkbWluaXN0cmF0b3IwggEiMA0GCSqG
SIb3DQEBAQUAA4IBDwAwggEKAoIBAQC00ipGosoB9c+J0xNOZxeCBzVCO14OvQ1W
x1apYy6mIb9prbW+JDzzC9PV/Vq/3jARGe7n1nCklzGWESfGzBB+DXRO0z1A+BRJ
2jDh6/wym4atB45R9dkfDbhTFmWVmNPVrc5qYkC3JJhmeuhJcz71XBsSL7l9/3qd
ruXB/ZeBHSkJLkHVoEviacejKGi9ajuNY0Oo4wY7GDN+S8RQP4X84kKxzJRSwcT8
83/kHq2b83pwSygxfLUcz0FLfJeGNf0NtD+ACurznbUELrNDF/xYGJeCnxssmTOy
x4BtzA0RLINw4ews8+mPW0frBoCmx7KpQheT7hWYTGZaumVCVCMbAgMBAAGjgdkw
gdYwDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCBeAwEwYDVR0lBAwwCgYIKwYB
BQUHAwIwHQYDVR0OBBYEFKP9zS5hQtIMB4Xhm3asjv/ZC0QpMB8GA1UdIwQYMBaA
FKrDVRKMwNLPigRWgvEnfgyfERiyMGEGA1UdIARaMFgwVgYEVR0gADBOMEwGCCsG
AQUFBwICMEAMPlRoaXMgaXMgYSBkdW1teSBhZG1pbmlzdHJhdG9yIGNlcnRpZmlj
YXRlIGZvciB0ZXN0aW5nIHB1cnBvc2VzMA0GCSqGSIb3DQEBDQUAA4ICAQBfCGjQ
PlYTy1J3o94tGlE26Jwy8b3z/x3zNjztZ4QX5wAIkiUoT24DcZsZp9rlKMHsr4Dc
v/JcBKnNrfYD+ESCEXcZcuUIBbv4oErY+fAsmp6gW62gQnDF6GZCfz+KiTy+vtB4
93yvbKFepNfI5lgnVh443iD3TSbFmQYfeWLYYyqwjgNxFnPffPZ6w2cV7xw5pmF3
FI5RM5SBhSEl0U3Aqbvnklw3A5mHis4t4joaptksg+yVExt38azhS34eIkGUbiGK
sfbgr7+qaaqX1MRSrjE5FVh9uCs5ALmHBiZ5iEX1i3NwmLoqth71+AD11yUgX6LG
p/kc85OIk1mjkom27ncY+wQ5lSZKuK8Ts1zQSD8iGalL7RSNnRALr+97mDBeZJYB
BGPiEYj7UUC0NKw7qcLQ5bowfHnBZUAZbXWdR5AJa7VsPDH6k9Cvy/R9h0miyQF2
QMs3+mYHLNdLTzqSkUq9XYnZWbm7CwprH1dW2iW78PdfOtDl90MhbGkVR50xpHNC
3hwdBe0hV9RIw46Qtwb8PZSJq8EFlNrSK0J7882JwG8CDhOBxgzQGAahv3wb0B1/
W3LRVbR1D9UyvDKN121uw025lJ+rCTUJ5T+fepyQxdvkH+IrmNvkh0kcZISG1If4
HASDWFN9OMjvNesiRFHgpNZ26Xh347DfNvNrXQ==
-----END CERTIFICATE-----
{{ end -}}

{{/*
The trusted certificates: the global ones, else those of Core, else the test CA when the demo is on.
*/}}
{{- define "core.trustedCertificates" -}}
{{- $trusted := pluck "certificates" .Values.global.trusted .Values.trusted | compact | first -}}
{{- if $trusted -}}
{{- $trusted -}}
{{- else if (.Values.demo).enabled -}}
{{- include "core.demo.rootCa" . -}}
{{- end -}}
{{- end -}}

{{/*
The certificate of an administrator with the source external: the one in the values, else the one of the test
administrator when the demo is on.
*/}}
{{- define "core.adminCertificate" -}}
{{- if (.Values.registerAdmin.admin).certificate -}}
{{- .Values.registerAdmin.admin.certificate -}}
{{- else if (.Values.demo).enabled -}}
{{- include "core.demo.adminCertificate" . -}}
{{- end -}}
{{- end -}}

{{/*
The Base64 text of PEM certificates without markers and white space, so that line breaks do not count in a comparison.
*/}}
{{- define "core.certificateBody" -}}
{{- regexReplaceAll "-----[A-Z ]+-----|\\s" (toString .) "" -}}
{{- end -}}

{{/*
Without the demo, refuse certificates that contain a test certificate. Call with
(list . "the.key" certificates). The ILM chart calls it for the certificates of its other components.
The first 64 characters identify a certificate, because they contain its random serial number.
*/}}
{{- define "core.refuseTestCertificates" -}}
{{- $context := index . 0 -}}
{{- if not ($context.Values.demo).enabled -}}
{{- $body := include "core.certificateBody" (index . 2) -}}
{{- range list "core.demo.rootCa" "core.demo.adminCertificate" -}}
{{- if contains (include . $context | include "core.certificateBody" | trunc 64) $body -}}
{{- fail (printf "%s holds a test certificate whose private key is public. Replace it with your own certificate. For a demo, set %s to true" (index $ 1) (include "core.valueKey" (list $context "demo.enabled"))) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Without the demo, refuse the test certificates and a missing certificate. Call once from the template of the workload.
*/}}
{{- define "core.validateCertificates" -}}
{{- if not (.Values.demo).enabled -}}
{{- $demoKey := include "core.valueKey" (list . "demo.enabled") -}}
{{- $trustedKey := include "core.valueKey" (list . "trusted.certificates") -}}
{{- $adminKey := include "core.valueKey" (list . "registerAdmin.admin.certificate") -}}
{{- include "core.refuseTestCertificates" (list . "global.trusted.certificates" (.Values.global.trusted).certificates) -}}
{{- include "core.refuseTestCertificates" (list . $trustedKey (.Values.trusted).certificates) -}}
{{- include "core.refuseTestCertificates" (list . $adminKey (.Values.registerAdmin.admin).certificate) -}}
{{- if not (include "core.trustedCertificates" . | trim) -}}
{{- fail (printf "Set global.trusted.certificates or %s to the CA certificates that the platform trusts. The test CA is no longer the default. For a demo, set %s to true" $trustedKey $demoKey) -}}
{{- end -}}
{{- if and .Values.registerAdmin.enabled (eq .Values.registerAdmin.source "external") (not (include "core.adminCertificate" . | trim)) -}}
{{- fail (printf "Set %s to the certificate of the first administrator, or %s to generated, or %s to false. The test administrator is no longer the default. For a demo, set %s to true" $adminKey (include "core.valueKey" (list . "registerAdmin.source")) (include "core.valueKey" (list . "registerAdmin.enabled")) $demoKey) -}}
{{- end -}}
{{- end -}}
{{- end -}}

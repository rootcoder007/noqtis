# Live interoperation: the open-data hosts

`NQNET=1 sh tests/tls/net.sh tlcli tlget hget` (ctest `tlnet`, opt-in,
never in default CI) fetched `https://<host>/` with `nqhreq` (no
redirects followed, the system bundle as anchors) from each host crimlab
reads, on 2026-11-24 from Linux. Every row is a verified handshake (full
chain, subjectAltName, validity) and an HTTP answer. TLS is the version,
suite and group (TLS code points); EMS says whether TLS 1.2 used the
extended master secret; key is the leaf certificate's key (from
`tlcli`); status is the HTTP status of `/`. Public servers change: rerun
before relying on a row.

| host | TLS | suite | group | EMS | key | status |
|---|---|---|---|---|---|---|
| data.ontario.ca | 0304 | 1302 | 11ec | 1 | rsa2048 | 200 |
| ckan0.cf.opendata.inter.prod-toronto.ca | 0304 | 1301 | 11ec | 1 | ec-p256 | 200 |
| donnees.montreal.ca | 0304 | 1301 | 11ec | 1 | rsa2048 | 200 |
| open.canada.ca | 0304 | 1301 | 0017 | 1 | rsa2048 | 302 |
| data.gov.uk | 0304 | 1301 | 11ec | 1 | rsa2048 | 301 |
| data.gov.au | 0304 | 1301 | 11ec | 1 | rsa2048 | 200 |
| services.arcgis.com | 0304 | 1302 | 11ec | 1 | rsa2048 | 200 |
| www150.statcan.gc.ca | 0303 | c02c | 001d | 1 | ec-p256 | 403 |
| data.cityofnewyork.us | 0303 | c02f | 0018 | 0 | rsa2048 | 301 |
| data.cityofchicago.org | 0303 | c02f | 0018 | 0 | rsa2048 | 200 |
| data.lacity.org | 0303 | c02f | 0018 | 0 | rsa2048 | 200 |
| www.siu.on.ca | 0304 | 1301 | 001d | 1 | rsa2048 | 200 |
| data.crimlab.dev | 0304 | 1301 | 11ec | 1 | ec-p256 | 200 |
| crimlab.dev | 0304 | 1301 | 11ec | 1 | ec-p256 | 200 |
| ec.europa.eu | 0304 | 1301 | 001d | 1 | rsa2048 | 301 |
| data.police.uk | 0304 | 1301 | 001d | 1 | rsa2048 | 200 |
| api.usa.gov | 0304 | 1301 | 0017 | 1 | rsa2048 | 404 |
| api.data.gov | 0304 | 1301 | 0017 | 1 | rsa2048 | 200 |
| cde.ucr.cjis.gov | 0304 | 1302 | 001d | 1 | rsa4096 | 200 |
| api.github.com | 0304 | 1301 | 001d | 1 | ec-p256 | 200 |
| github.com | 0304 | 1301 | 001d | 1 | ec-p256 | 200 |
| bocsar.nsw.gov.au | 0304 | 1301 | 11ec | 1 | ec-p256 | 200 |
| geodash.vpd.ca | 0304 | 1301 | 0017 | 1 | rsa2048 | 200 |
| bjs.ojp.gov | 0304 | 1301 | 11ec | 1 | rsa2048 | 200 |

# QuantEdge Labs Verified-5 Telegraph Miner (`quantedge-labs-verified5`)

Production Telegraph Protocol miner (**Registration `#6520`**) serving five live, node-verified specialist intents across Science, Cybersecurity Infrastructure, Weather, and Crypto Markets.

## Served Intents (5/5 Live & Node-Verified)

| Intent | Endpoint | Upstream Authority |
|---|---|---|
| `ACADEMIC_SEARCH_GENERAL` | `POST https://stylefuse.top/telegraph/academic-search` | OpenAlex + Crossref + arXiv |
| `SSL_VERIFICATION_CERT` | `POST https://stylefuse.top/telegraph/ssl-verify` | Direct TLS/X.509 handshake inspection |
| `DNS_RECORD_LOOKUP_GENERAL` | `POST https://stylefuse.top/telegraph/dns-lookup` | Authoritative DNS over HTTPS (`A/AAAA/MX/TXT/NS/CNAME/SOA/CAA/DMARC/SPF`) |
| `CRYPTO_PRICE_USD` | `POST https://stylefuse.top/telegraph/crypto-price` | Multi-venue live spot feeds (Binance / Coinbase / CoinGecko fallback) |
| `WEATHER_CHECK_TEMPERATURE` | `POST https://stylefuse.top/telegraph/weather-temp` | Open-Meteo geocoded real-time METAR/grid forecast |

## Registration Metadata

- **Miner Name**: `quantedge-labs-verified5`
- **Registration ID**: `#6520` (Ethereum Sepolia, block `12371629`)
- **Transaction**: `0xc8cd2599538a477fe982255258b04122f2397ca7b1b43093bb554463b356f908`
- **Manifest URL**: `https://stylefuse.top/telegraph/quantedge-verified5-miner.yaml`
- **Manifest SHA-256**: `0xab7195db862c1bf8996f59605fc2e3ce20285bc6de82c9f12db1456e343c28b2`
- **Fee Floor**: `$0.01` USDC (testnet)

## Quick Smoke Test

```bash
curl -sS -X POST https://stylefuse.top/telegraph/ssl-verify \
  -H "Content-Type: application/json" \
  -d '{"domain":"cloudflare.com"}'

curl -sS -X POST https://stylefuse.top/telegraph/dns-lookup \
  -H "Content-Type: application/json" \
  -d '{"domain":"fastly.com","record_type":"DMARC"}'

curl -sS -X POST https://stylefuse.top/telegraph/crypto-price \
  -H "Content-Type: application/json" \
  -d '{"asset":"bitcoin"}'
```

## Files

- `miner.yaml` — Exact hosted Telegraph miner manifest matching on-chain SHA-256.
- `telegraph_miners.py` — Market & weather handlers (`CRYPTO_PRICE_USD`, `WEATHER_CHECK_TEMPERATURE`).
- `telegraph_sci_miner.py` — Science & infrastructure handlers (`ACADEMIC_SEARCH_GENERAL`, `SSL_VERIFICATION_CERT`, `DNS_RECORD_LOOKUP_GENERAL`).

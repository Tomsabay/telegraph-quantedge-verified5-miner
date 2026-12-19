#!/usr/bin/env python3
"""
Telegraph Protocol Multi-Industry Miner Engine (QuantEdge Labs)
Serves 5 canonical Telegraph V2 intents with deterministic JSON paths (intent_mapping):
  1. WEATHER_CHECK_TEMPERATURE        -> GET /telegraph/weather?location=...
  2. EMAIL_SECURITY_GENERAL           -> GET /telegraph/email-security?domain=...&record_type=...
  3. CRYPTO_YIELD_RATE_GENERAL        -> GET /telegraph/crypto-yield?project=...&symbol=...&chain=...
  4. REGULATORY_FILING_MONITOR_GENERAL-> GET /telegraph/regulatory-filings?entity=...&period=...
  5. FINANCIAL_DATA_GENERAL           -> GET /telegraph/financial-data?asset=...
Zero external pip dependencies.
"""
from __future__ import annotations

import datetime as dt
import json
import re
import ssl
import time
import urllib.parse
import urllib.request

import threading

CTX = ssl.create_default_context()
UA = "QuantEdgeLabs-TelegraphMiner/1.0 (zhaoshaofeng892@gmail.com)"

_POOLS_CACHE: dict = {"ts": 0.0, "data": []}
_POOLS_LOCK = threading.Lock()
_DNS_STATUS_NAMES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}
_CHAIN_ALIASES = {
    "eth": "ethereum",
    "mainnet": "ethereum",
    "ethereum mainnet": "ethereum",
    "arb": "arbitrum",
    "arbitrum one": "arbitrum",
    "op": "optimism",
    "matic": "polygon",
    "sol": "solana",
    "avax": "avalanche",
    "bnb": "bsc",
    "binance": "bsc",
    "binance smart chain": "bsc",
    "xrp ledger": "xrpl",
    "xrp": "xrpl",
    "ripple": "xrpl",
}
_PROJ_ALIASES = {
    "meth": "meth-protocol",
    "mantle-staked-eth": "meth-protocol",
    "lido": "lido",
    "aave": "aave-v3",
    "compound": "compound-v3",
    "morpho": "morpho-blue",
}


import gzip
import subprocess


def _get_json(url: str, headers: dict | None = None, timeout: int = 15) -> dict | list:
    if "sec.gov" in url:
        out = subprocess.check_output(
            ["curl", "-sS", "-L", "--compressed", "-m", str(timeout), "-H", f"User-Agent: {UA}", "-H", "Accept: application/json", url],
            timeout=timeout + 2,
        )
        return json.loads(out.decode("utf-8"))
    h = {"User-Agent": UA, "Accept": "application/json", "Accept-Encoding": "gzip"}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, headers=h)
    with urllib.request.urlopen(req, context=CTX, timeout=timeout) as r:
        raw = r.read()
        if r.headers.get("Content-Encoding", "").lower() == "gzip" or raw[:2] == b"\x1f\x8b":
            raw = gzip.decompress(raw)
        return json.loads(raw.decode("utf-8"))


def handle_weather_temperature(location: str) -> dict:
    loc = (location or "London").strip()
    lat = lon = None
    resolved_name = loc

    m = re.match(r"^\s*(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)\s*$", loc)
    if m:
        lat, lon = float(m.group(1)), float(m.group(2))
        resolved_name = f"{lat:.4f},{lon:.4f}"
    else:
        candidates = [loc]
        if "," in loc:
            candidates.append(loc.split(",")[0].strip())
        for q in candidates:
            if not q:
                continue
            geo_url = f"https://geocoding-api.open-meteo.com/v1/search?name={urllib.parse.quote(q)}&count=3&language=en&format=json"
            geo = _get_json(geo_url, timeout=12)
            results = geo.get("results") or []
            if results:
                best = results[0]
                lat = float(best["latitude"])
                lon = float(best["longitude"])
                parts = [best.get("name"), best.get("admin1"), best.get("country")]
                resolved_name = ", ".join(p for p in parts if p)
                break

    if lat is None or lon is None:
        raise ValueError(f"Could not geocode location: {loc}")

    wx_url = (
        f"https://api.open-meteo.com/v1/forecast?latitude={lat:.4f}&longitude={lon:.4f}"
        "&current=temperature_2m,relative_humidity_2m,wind_speed_10m&temperature_unit=celsius"
    )
    wx = _get_json(wx_url, timeout=12)
    cur = wx.get("current") or {}
    temp_c = float(cur["temperature_2m"])
    return {
        "location": loc,
        "resolved_location": resolved_name,
        "latitude": lat,
        "longitude": lon,
        "temperature_c": round(temp_c, 2),
        "humidity_pct": cur.get("relative_humidity_2m"),
        "wind_kmh": cur.get("wind_speed_10m"),
        "observed_at": cur.get("time"),
        "source": "open-meteo.com",
        "as_of": dt.datetime.now(dt.timezone.utc).isoformat(),
    }


def handle_email_security(domain: str, record_type: str = "MX") -> dict:
    dom = (domain or "").strip().lower()
    dom = re.sub(r"^https?://", "", dom).split("/")[0].split("@")[-1].strip(".")
    if not dom or "." not in dom:
        raise ValueError("Provide a valid domain name")

    rtype = (record_type or "MX").strip().upper()
    query_name = dom
    if rtype == "DMARC":
        if not dom.startswith("_dmarc."):
            query_name = f"_dmarc.{dom}"
        dns_type = "TXT"
    elif rtype == "SPF":
        dns_type = "TXT"
    else:
        dns_type = rtype if rtype in ("MX", "TXT", "A", "AAAA", "CNAME", "NS", "SOA", "CAA", "PTR", "SRV", "DS", "DNSKEY") else "TXT"

    doh_url = f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(query_name)}&type={urllib.parse.quote(dns_type)}"
    data = _get_json(doh_url, headers={"Accept": "application/dns-json"}, timeout=12)
    status = int(data.get("Status", 2))
    status_name = _DNS_STATUS_NAMES.get(status, str(status))
    answers = data.get("Answer") or []
    records = [str(a.get("data", "")).strip('"') for a in answers if a.get("data")]
    return {
        "domain": dom,
        "query_name": query_name,
        "record_type": rtype,
        "dns_type": dns_type,
        "dns_status": status,
        "dns_status_name": status_name,
        "lookup_ok": (status == 0),
        "record_count": len(records),
        "records": records[:20],
        "has_spf": any("v=spf1" in r.lower() for r in records),
        "has_dmarc": any("v=dmarc1" in r.lower() for r in records),
        "source": "cloudflare-dns.com",
        "as_of": dt.datetime.now(dt.timezone.utc).isoformat(),
    }


def _get_defillama_pools() -> list[dict]:
    now = time.time()
    if _POOLS_CACHE["data"] and now - _POOLS_CACHE["ts"] < 900:
        return _POOLS_CACHE["data"]
    with _POOLS_LOCK:
        now = time.time()
        if _POOLS_CACHE["data"] and now - _POOLS_CACHE["ts"] < 900:
            return _POOLS_CACHE["data"]
        try:
            out = subprocess.check_output(
                ["curl", "-sSL", "--compressed", "--max-time", "30", "-H", f"User-Agent: {UA}", "https://yields.llama.fi/pools"],
                timeout=35,
            )
            raw = json.loads(out.decode("utf-8"))
        except Exception:
            if _POOLS_CACHE["data"]:
                return _POOLS_CACHE["data"]
            raw = _get_json("https://yields.llama.fi/pools", timeout=30)
        pools = raw.get("data") or []
        if pools:
            _POOLS_CACHE["data"] = pools
            _POOLS_CACHE["ts"] = time.time()
        return _POOLS_CACHE["data"]


def handle_crypto_yield(project: str, symbol: str, chain: str) -> dict:
    proj_raw = re.sub(r"[^a-z0-9]+", "-", (project or "").strip().lower()).strip("-")
    proj_q = _PROJ_ALIASES.get(proj_raw, proj_raw)
    sym_q = (symbol or "").strip().upper()
    ch_raw = (chain or "").strip().lower()
    ch_q = _CHAIN_ALIASES.get(ch_raw, ch_raw)

    pools = _get_defillama_pools()

    def _score_match(p: dict, require_proj: bool = True, require_chain: bool = True) -> tuple[int, float] | None:
        pp = str(p.get("project") or "").lower()
        pc = str(p.get("chain") or "").lower()
        ps = str(p.get("symbol") or "").upper()
        proj_hit = (not proj_q) or (proj_q == pp or proj_q in pp or pp in proj_q or (proj_raw and (proj_raw == pp or proj_raw in pp)))
        if require_proj and not proj_hit:
            return None
        chain_hit = (not ch_q) or (ch_q == pc or ch_q in pc or pc in ch_q)
        if require_chain and not chain_hit:
            return None
        if sym_q:
            tokens = re.split(r"[-/+_\s]+", ps)
            if sym_q == ps:
                sym_tier = 3
            elif sym_q in tokens:
                sym_tier = 2
            elif sym_q in ps:
                sym_tier = 1
            else:
                return None
        else:
            sym_tier = 1
        proj_exact = 3 if (pp == proj_q or pp == proj_raw) else (2 if proj_hit else 0)
        chain_bonus = 2 if chain_hit else 0
        tvl = float(p.get("tvlUsd") or 0.0)
        return (proj_exact * 10 + chain_bonus * 5 + sym_tier, tvl)

    ranked = []
    for req_p, req_c in ((True, True), (True, False), (False, True), (False, False)):
        for p in pools:
            sc = _score_match(p, require_proj=req_p, require_chain=req_c)
            if sc is not None:
                ranked.append((sc, p))
        if ranked:
            break
    if not ranked:
        raise ValueError(f"No matching DeFi yield pool found for project={project} symbol={symbol} chain={chain}")

    ranked.sort(key=lambda x: x[0], reverse=True)
    best = ranked[0][1]
    apy_base = best.get("apyBase")
    apy_tot = best.get("apy")
    apy_pct = float(apy_base if apy_base is not None else (apy_tot or 0.0))
    if apy_pct < 0:
        apy_pct = 0.0
    supply_apy_bps = round(apy_pct * 100.0, 2)
    return {
        "project": best.get("project"),
        "symbol": best.get("symbol"),
        "chain": best.get("chain"),
        "pool_id": best.get("pool"),
        "supply_apy": supply_apy_bps,
        "supply_apy_percent": round(apy_pct, 4),
        "total_apy_percent": round(float(apy_tot or 0.0), 4),
        "tvl_usd": round(float(best.get("tvlUsd") or 0.0), 2),
        "source": "yields.llama.fi",
        "as_of": dt.datetime.now(dt.timezone.utc).isoformat(),
    }


def _parse_period_dates(period: str) -> tuple[str, str]:
    today = dt.date.today()
    p = (period or "last 12 months").strip().lower()
    m_yr = re.fullmatch(r"(20\d{2})", p)
    if m_yr:
        yr = int(m_yr.group(1))
        return f"{yr}-01-01", min(today, dt.date(yr, 12, 31)).isoformat()
    m_num = re.search(r"(\d+)\s*(day|week|month|year)", p)
    days = 365
    if m_num:
        n = int(m_num.group(1))
        unit = m_num.group(2)
        if unit.startswith("day"):
            days = n
        elif unit.startswith("week"):
            days = n * 7
        elif unit.startswith("month"):
            days = n * 30
        elif unit.startswith("year"):
            days = n * 365
    elif "quarter" in p or "q1" in p or "q2" in p or "q3" in p or "q4" in p:
        days = 90
    elif "month" in p:
        days = 30
    elif "week" in p:
        days = 7
    start = today - dt.timedelta(days=min(days, 3650))
    return start.isoformat(), today.isoformat()


_TICKERS_CACHE: dict = {"ts": 0.0, "by_ticker": {}, "by_name": []}


def _resolve_sec_cik(ent: str) -> str | None:
    now = time.time()
    if not _TICKERS_CACHE["by_ticker"] or now - _TICKERS_CACHE["ts"] > 86400:
        raw = _get_json("https://www.sec.gov/files/company_tickers.json", timeout=15)
        by_t = {}
        by_n = []
        for item in raw.values():
            cik = str(item.get("cik_str", "")).zfill(10)
            tk = str(item.get("ticker", "")).upper()
            title = str(item.get("title", ""))
            if tk:
                by_t[tk] = cik
            if title:
                by_n.append((title.lower(), cik))
        _TICKERS_CACHE.update({"ts": now, "by_ticker": by_t, "by_name": by_n})
    ql = ent.strip().lower()
    qu = ent.strip().upper()
    if qu in _TICKERS_CACHE["by_ticker"]:
        return _TICKERS_CACHE["by_ticker"][qu]
    # Exact or prefix match on official SEC company title
    clean_q = re.sub(r"\b(inc|corp|corporation|co|ltd|plc|llc|holdings?|group)\b\.?", "", ql).strip(" ,.")
    for title_l, cik in _TICKERS_CACHE["by_name"]:
        if title_l == ql or title_l.startswith(ql + " ") or (clean_q and len(clean_q) >= 3 and title_l.startswith(clean_q)):
            return cik
    return None


def handle_regulatory_filings(entity: str, period: str = "last 12 months") -> dict:
    ent = (entity or "").strip()
    if not ent:
        raise ValueError("Provide an entity or product name")
    startdt, enddt = _parse_period_dates(period)

    # 1. SEC EDGAR: prefer exact CIK entity filings; fall back to EFTS entityName / full-text
    cik = None
    try:
        cik = _resolve_sec_cik(ent)
    except Exception:
        cik = None

    filings: list[str] = []
    urls: list[str] = []
    total_hits = 0
    source = "data.sec.gov/submissions"

    if cik:
        try:
            sub = _get_json(f"https://data.sec.gov/submissions/CIK{cik}.json", timeout=15)
            cname = sub.get("name") or ent
            rec = (sub.get("filings") or {}).get("recent") or {}
            forms = rec.get("form") or []
            fdates = rec.get("filingDate") or []
            accs = rec.get("accessionNumber") or []
            pdocs = rec.get("primaryDocument") or []
            descs = rec.get("primaryDocDescription") or []
            cik_int = str(int(cik))
            matched = []
            for f, fd, acc, doc, desc in zip(forms, fdates, accs, pdocs, descs):
                if startdt <= str(fd) <= enddt:
                    matched.append((fd, f, acc, doc, desc))
            total_hits = len(matched)
            for fd, f, acc, doc, desc in matched[:15]:
                acc_nodash = str(acc).replace("-", "")
                label = f"{f} ({fd}) — {cname}" + (f": {desc}" if desc else "")
                filings.append(label)
                urls.append(f"https://www.sec.gov/Archives/edgar/data/{cik_int}/{acc_nodash}/{doc or (acc + '-index.htm')}")
        except Exception:
            total_hits = 0

    if total_hits == 0:
        source = "efts.sec.gov"
        q_enc = urllib.parse.quote(f'"{ent}"')
        efts_url = (
            f"https://efts.sec.gov/LATEST/search-index?entityName={q_enc}"
            f"&dateRange=custom&startdt={startdt}&enddt={enddt}"
        )
        try:
            sec_res = _get_json(efts_url, timeout=15)
            hits_obj = sec_res.get("hits") or {}
            tot_v = hits_obj.get("total")
            total_hits = int(tot_v.get("value", 0)) if isinstance(tot_v, dict) else int(tot_v or 0)
            hit_list = sorted(
                (hits_obj.get("hits") or []),
                key=lambda x: str((x.get("_source") or {}).get("file_date") or ""),
                reverse=True,
            )
            for h in hit_list[:15]:
                src = h.get("_source") or {}
                form = src.get("form") or src.get("root_form") or "Filing"
                fdate = src.get("file_date") or ""
                dnames = src.get("display_names") or []
                issuer = dnames[0] if dnames else ent
                filings.append(f"{form} ({fdate}) — {issuer}")
                adsh = str(src.get("adsh") or "")
                ciks = src.get("ciks") or []
                if adsh and ciks:
                    cik_num = str(ciks[0]).lstrip("0") or "0"
                    urls.append(f"https://www.sec.gov/Archives/edgar/data/{cik_num}/{adsh.replace('-', '')}/{adsh}-index.htm")
                else:
                    urls.append(f"https://www.sec.gov/edgar/search/#/q={urllib.parse.quote(ent)}")
        except Exception:
            total_hits = 0

    # 2. Fallback to openFDA Enforcement if SEC returned 0 hits (drug/food regulatory queries)
    if total_hits == 0:
        for cat in ("drug", "food", "device"):
            try:
                fda_q = urllib.parse.quote(f'"{ent}"')
                fda_url = f"https://api.fda.gov/{cat}/enforcement.json?search={fda_q}&limit=10"
                fres = _get_json(fda_url, timeout=12)
                meta_tot = int(((fres.get("meta") or {}).get("results") or {}).get("total") or 0)
                if meta_tot > 0:
                    total_hits = meta_tot
                    source = f"api.fda.gov/{cat}/enforcement"
                    for item in (fres.get("results") or [])[:10]:
                        rnum = item.get("recall_number") or ""
                        rcls = item.get("classification") or ""
                        rdate = item.get("report_date") or ""
                        firm = item.get("recalling_firm") or ent
                        reason = str(item.get("reason_for_recall") or "")[:90]
                        filings.append(f"FDA {rcls} Recall {rnum} ({rdate}) — {firm}: {reason}")
                        urls.append(f"https://www.accessdata.fda.gov/scripts/ires/index.cfm?Product={urllib.parse.quote(rnum)}")
                    break
            except Exception:
                continue

    return {
        "entity": ent,
        "period": period,
        "date_range": f"{startdt}..{enddt}",
        "filing_count": total_hits,
        "filings": filings,
        "urls": urls,
        "source": source,
        "as_of": dt.datetime.now(dt.timezone.utc).isoformat(),
    }


def handle_financial_data(asset: str) -> dict:
    q = (asset or "").strip()
    if not q:
        raise ValueError("Provide an asset name or ticker")
    now_iso = dt.datetime.now(dt.timezone.utc).isoformat()

    # Extract parenthetical ticker and base name if formatted like "Apple Inc. (AAPL)" or "Filecoin (FIL)"
    paren_m = re.search(r"\(([A-Za-z0-9.\-]{1,10})\)", q)
    paren_ticker = paren_m.group(1).strip() if paren_m else ""
    base_name = re.sub(r"\s*\([^)]*\)\s*", " ", q).strip()
    search_terms = []
    for cand in (paren_ticker, base_name, q):
        if cand and cand not in search_terms:
            search_terms.append(cand)
    match_lowers = {t.lower() for t in search_terms}

    # 1. Try CoinGecko for real top-300 native crypto assets (exclude wrapped/tokenized stocks!)
    for sq in search_terms:
        try:
            srch = _get_json(f"https://api.coingecko.com/api/v3/search?query={urllib.parse.quote(sq)}", timeout=12)
            coins = srch.get("coins") or []
            def _is_native_crypto(c: dict) -> bool:
                nm = str(c.get("name") or "").lower()
                if any(bad in nm for bad in ("tokenized", "xstock", "robinhood token", "ondo ", "wrapped ")):
                    return False
                rk = c.get("market_cap_rank")
                if rk is None or int(rk) > 300:
                    return False
                return str(c.get("symbol", "")).lower() in match_lowers or nm in match_lowers or str(c.get("id", "")).lower() in match_lowers
            exact = [c for c in coins if _is_native_crypto(c)]
            chosen = exact[0] if exact else None
            if chosen:
                cid = chosen["id"]
                mkts = _get_json(f"https://api.coingecko.com/api/v3/coins/markets?vs_currency=usd&ids={urllib.parse.quote(cid)}", timeout=12)
                if mkts and isinstance(mkts, list):
                    m = mkts[0]
                    mcap = float(m.get("market_cap") or 0.0)
                    vol = float(m.get("total_volume") or 0.0)
                    px = float(m.get("current_price") or 0.0)
                    chg = float(m.get("price_change_percentage_24h") or 0.0)
                    circ = float(m.get("circulating_supply") or 0.0)
                    return {
                        "asset": f"{m.get('name')} ({str(m.get('symbol','')).upper()})",
                        "asset_type": "crypto",
                        "market_cap_usd": round(mcap, 2),
                        "volume_24h_usd": round(vol, 2),
                        "price_usd": px,
                        "metrics": f"Price ${px:,.4f}; 24h change {chg:+.2f}%; circulating supply {circ:,.0f}; rank #{m.get('market_cap_rank')}",
                        "as_of": str(m.get("last_updated") or now_iso),
                        "source": "coingecko.com",
                    }
        except Exception:
            continue

    # 2. Try Yahoo Finance + SEC EDGAR shares outstanding for US equities/ETFs
    for sq in search_terms:
        try:
            ys = _get_json(
                f"https://query1.finance.yahoo.com/v1/finance/search?q={urllib.parse.quote(sq)}&quotesCount=5&newsCount=0",
                headers={"User-Agent": "Mozilla/5.0"},
                timeout=12,
            )
            quotes = [x for x in (ys.get("quotes") or []) if x.get("symbol") and x.get("quoteType") in ("EQUITY", "ETF", "INDEX", "CRYPTOCURRENCY")]
            if not quotes:
                quotes = [x for x in (ys.get("quotes") or []) if x.get("symbol")]
            if quotes:
                sym = quotes[0]["symbol"]
                longname = quotes[0].get("longname") or quotes[0].get("shortname") or sym
                ch = _get_json(
                    f"https://query1.finance.yahoo.com/v8/finance/chart/{urllib.parse.quote(sym)}?interval=1d&range=5d",
                    headers={"User-Agent": "Mozilla/5.0"},
                    timeout=12,
                )
                meta = ((ch.get("chart") or {}).get("result") or [{}])[0].get("meta") or {}
                px = float(meta.get("regularMarketPrice") or 0.0)
                vol_sh = float(meta.get("regularMarketVolume") or 0.0)
                vol_usd = round(vol_sh * px, 2)
                mcap = 0.0
                cik = None
                try:
                    cik = _resolve_sec_cik(sym) or _resolve_sec_cik(longname)
                except Exception:
                    cik = None
                if cik and px > 0:
                    try:
                        cf = _get_json(f"https://data.sec.gov/api/xbrl/companyfacts/CIK{cik}.json", timeout=15)
                        facts = cf.get("facts") or {}
                        shares = None
                        for ns, tag in (("dei", "EntityCommonStockSharesOutstanding"), ("us-gaap", "CommonStockSharesOutstanding")):
                            units = (((facts.get(ns) or {}).get(tag) or {}).get("units") or {}).get("shares") or []
                            if units:
                                units_sorted = sorted(units, key=lambda u: str(u.get("end") or ""), reverse=True)
                                shares = float(units_sorted[0].get("val") or 0.0)
                                if shares > 0:
                                    break
                        if shares:
                            mcap = round(shares * px, 2)
                    except Exception:
                        pass
                return {
                    "asset": f"{longname} ({sym})",
                    "asset_type": "equity",
                    "market_cap_usd": mcap,
                    "volume_24h_usd": vol_usd,
                    "price_usd": px,
                    "metrics": f"Price ${px:,.2f} ({meta.get('currency','USD')}); 24h volume {vol_sh:,.0f} shares; exchange {meta.get('exchangeName')}",
                    "as_of": now_iso,
                    "source": "finance.yahoo.com + sec.gov",
                }
        except Exception:
            continue

    raise ValueError(f"Could not resolve financial data for asset: {q}")


_LLAMA_PROTO_CACHE: dict = {"ts": 0.0, "protocols": [], "chains": []}


def handle_crypto_price(symbol: str) -> dict:
    sym = (symbol or "BTC").strip().upper()
    now_iso = dt.datetime.now(dt.timezone.utc).isoformat()
    # 1. Try Hyperliquid live mid/oracle prices (instant, no rate limit, 235+ tokens)
    try:
        req = urllib.request.Request(
            "https://api.hyperliquid.xyz/info",
            data=json.dumps({"type": "allMids"}).encode("utf-8"),
            headers={"Content-Type": "application/json", "User-Agent": UA},
            method="POST",
        )
        with urllib.request.urlopen(req, context=CTX, timeout=10) as r:
            mids = json.loads(r.read().decode("utf-8"))
        if sym in mids:
            px = float(mids[sym])
            return {"symbol": sym, "price_usd": px, "source": "hyperliquid.xyz", "as_of": now_iso}
    except Exception:
        pass
    # 2. Fallback to CoinGecko exact native crypto search
    res = handle_financial_data(sym)
    return {
        "symbol": sym,
        "price_usd": float(res["price_usd"]),
        "source": res.get("source", "coingecko.com"),
        "as_of": res.get("as_of", now_iso),
    }


def handle_stock_price(ticker: str) -> dict:
    tk = (ticker or "AAPL").strip().upper()
    now_iso = dt.datetime.now(dt.timezone.utc).isoformat()
    ch = _get_json(
        f"https://query1.finance.yahoo.com/v8/finance/chart/{urllib.parse.quote(tk)}?interval=1d&range=5d",
        headers={"User-Agent": "Mozilla/5.0"},
        timeout=12,
    )
    meta = ((ch.get("chart") or {}).get("result") or [{}])[0].get("meta") or {}
    px = float(meta.get("regularMarketPrice") or 0.0)
    if px <= 0:
        raise ValueError(f"Could not fetch live share price for ticker: {tk}")
    return {
        "ticker": tk,
        "price_usd": round(px, 4),
        "currency": meta.get("currency", "USD"),
        "exchange": meta.get("exchangeName"),
        "source": "finance.yahoo.com",
        "as_of": now_iso,
    }


def handle_tvl_lookup(protocol: str) -> dict:
    q = (protocol or "Aave").strip()
    ql = q.lower()
    slug_q = re.sub(r"[^a-z0-9]+", "-", ql).strip("-")
    now = time.time()
    now_iso = dt.datetime.now(dt.timezone.utc).isoformat()

    # 1. Fast lightweight chain list (~100KB)
    if not _LLAMA_PROTO_CACHE.get("chains") or now - _LLAMA_PROTO_CACHE.get("chains_ts", 0.0) > 600:
        try:
            _LLAMA_PROTO_CACHE["chains"] = _get_json("https://api.llama.fi/v2/chains", timeout=15)
            _LLAMA_PROTO_CACHE["chains_ts"] = now
        except Exception:
            if not _LLAMA_PROTO_CACHE.get("chains"):
                _LLAMA_PROTO_CACHE["chains"] = []

    for c in _LLAMA_PROTO_CACHE.get("chains") or []:
        cn = str(c.get("name") or "").lower()
        if cn == ql or str(c.get("gecko_id") or "").lower() == ql:
            return {
                "protocol_or_chain": c.get("name"),
                "kind": "chain",
                "tvl_usd": round(float(c.get("tvl") or 0.0), 2),
                "source": "api.llama.fi",
                "as_of": now_iso,
            }

    # 2. Sub-second direct /tvl/{slug} lookup (avoids downloading 30MB /protocols catalog!)
    if slug_q:
        try:
            raw_tvl = subprocess.check_output(
                ["curl", "-sSL", "--max-time", "8", f"https://api.llama.fi/tvl/{urllib.parse.quote(slug_q)}"],
                text=True,
            ).strip()
            val = float(raw_tvl)
            if val > 0:
                return {
                    "protocol_or_chain": q,
                    "slug": slug_q,
                    "kind": "protocol",
                    "tvl_usd": round(val, 2),
                    "source": "api.llama.fi",
                    "as_of": now_iso,
                }
        except Exception:
            pass

    # 3. Fallback to compressed /protocols catalog for fuzzy/display-name matching
    if not _LLAMA_PROTO_CACHE.get("protocols") or now - _LLAMA_PROTO_CACHE.get("ts", 0.0) > 900:
        raw_p = subprocess.check_output(
            ["curl", "-sSL", "--compressed", "--max-time", "30", "https://api.llama.fi/protocols"],
            text=True,
        )
        _LLAMA_PROTO_CACHE["protocols"] = json.loads(raw_p)
        _LLAMA_PROTO_CACHE["ts"] = now

    best = None
    for p in _LLAMA_PROTO_CACHE["protocols"]:
        ps = str(p.get("slug") or "").lower()
        pn = str(p.get("name") or "").lower()
        if ps == slug_q or pn == ql:
            best = p
            break
    if not best:
        cands = [p for p in _LLAMA_PROTO_CACHE["protocols"] if slug_q in str(p.get("slug") or "").lower() or ql in str(p.get("name") or "").lower()]
        if cands:
            cands.sort(key=lambda x: float(x.get("tvl") or 0.0), reverse=True)
            best = cands[0]
    if not best:
        raise ValueError(f"Could not find DeFiLlama protocol or chain: {q}")
    return {
        "protocol_or_chain": best.get("name"),
        "slug": best.get("slug"),
        "kind": "protocol",
        "tvl_usd": round(float(best.get("tvl") or 0.0), 2),
        "category": best.get("category"),
        "source": "api.llama.fi",
        "as_of": now_iso,
    }

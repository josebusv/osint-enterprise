"""
OSINT Enterprise Dashboard
Multi-identity risk monitoring with category breakdown.
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pandas as pd
import streamlit as st

DB_PATH = Path("storage/results.db")

# ─── Page config ──────────────────────────────────────────────────────────────

st.set_page_config(
    page_title="OSINT Enterprise",
    page_icon="🔍",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown("""
<style>
    /* Risk level badges */
    .badge { padding:3px 10px; border-radius:12px; font-weight:700; font-size:.8rem; }
    .badge-low      { background:#1a4731; color:#4ade80; }
    .badge-medium   { background:#4a3500; color:#fbbf24; }
    .badge-high     { background:#4a2000; color:#fb923c; }
    .badge-critical { background:#4a1010; color:#f87171; }
    /* Metric highlight */
    .stMetric { border-left:3px solid #334155; padding-left:1rem; }
</style>
""", unsafe_allow_html=True)


# ─── Helpers ──────────────────────────────────────────────────────────────────

LEVEL_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
LEVEL_COLOR = {"LOW": "#4ade80", "MEDIUM": "#fbbf24", "HIGH": "#fb923c", "CRITICAL": "#f87171"}

BADGE = {
    "LOW":      '<span class="badge badge-low">LOW</span>',
    "MEDIUM":   '<span class="badge badge-medium">MEDIUM</span>',
    "HIGH":     '<span class="badge badge-high">HIGH</span>',
    "CRITICAL": '<span class="badge badge-critical">CRITICAL</span>',
}


@st.cache_data(ttl=30)
def load_data() -> pd.DataFrame:
    if not DB_PATH.exists():
        return pd.DataFrame()
    conn = sqlite3.connect(DB_PATH)
    df = pd.read_sql_query(
        "SELECT * FROM audits ORDER BY timestamp DESC",
        conn,
    )
    conn.close()
    if df.empty:
        return df
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    # back-fill missing columns (older DB without v2 schema)
    for col in ["email_score","username_score","secrets_score",
                "email_count","username_count","secrets_count"]:
        if col not in df.columns:
            df[col] = 0
    if "identity_name" not in df.columns:
        df["identity_name"] = "unknown"
    return df


def delta_str(df: pd.DataFrame, identity: str) -> tuple[int, str]:
    """Return (current_score, delta_string) for an identity."""
    rows = df[df["identity_name"] == identity].sort_values("timestamp")
    if len(rows) < 2:
        return int(rows.iloc[-1]["score"]) if len(rows) else 0, None
    prev = int(rows.iloc[-2]["score"])
    curr = int(rows.iloc[-1]["score"])
    diff = curr - prev
    return curr, (f"+{diff}" if diff > 0 else str(diff)) if diff != 0 else None


# ─── Load ─────────────────────────────────────────────────────────────────────

df = load_data()

if df.empty:
    st.title("🔍 OSINT Enterprise")
    st.warning("No audit data found. Run `python run_monitor.py` first.")
    st.code("python run_monitor.py")
    st.stop()

identities = sorted(df["identity_name"].unique())

# ─── Sidebar ──────────────────────────────────────────────────────────────────

with st.sidebar:
    st.title("🔍 OSINT Enterprise")
    st.caption("Digital Footprint Monitor")
    st.divider()

    selected_identity = st.selectbox(
        "Identity",
        ["All"] + identities,
        index=0,
    )
    st.divider()

    # Quick stats per identity
    st.markdown("**Identity Risk Summary**")
    latest = (
        df.sort_values("timestamp")
          .groupby("identity_name")
          .last()
          .reset_index()
    )
    for _, row in latest.iterrows():
        lvl = row["level"]
        st.markdown(
            f"{BADGE.get(lvl,'')}&nbsp;&nbsp;`{row['identity_name']}`"
            f"&nbsp;&nbsp;**{int(row['score'])}**",
            unsafe_allow_html=True,
        )
    st.divider()
    st.caption(f"Last update: {df['timestamp'].max().strftime('%Y-%m-%d %H:%M')}")
    if st.button("🔄 Refresh"):
        st.cache_data.clear()
        st.rerun()

# ─── Filter ───────────────────────────────────────────────────────────────────

view = df if selected_identity == "All" else df[df["identity_name"] == selected_identity]

# ─── Header ───────────────────────────────────────────────────────────────────

title = "All Identities" if selected_identity == "All" else f"`{selected_identity}`"
st.title(f"🔍 OSINT Enterprise — {title}")

# ─── KPI Row ──────────────────────────────────────────────────────────────────

if selected_identity == "All":
    cols = st.columns(4)
    latest_per_id = (
        df.sort_values("timestamp")
          .groupby("identity_name")
          .last()
          .reset_index()
    )
    avg_score  = int(latest_per_id["score"].mean())
    worst      = latest_per_id.loc[latest_per_id["score"].idxmax()]
    critical   = (latest_per_id["level"] == "CRITICAL").sum()
    high_plus  = latest_per_id["level"].isin(["HIGH","CRITICAL"]).sum()

    cols[0].metric("Identities Monitored", len(identities))
    cols[1].metric("Avg Risk Score", avg_score)
    cols[2].metric("High / Critical", f"{high_plus} / {critical}")
    cols[3].metric("Highest Risk", worst["identity_name"], delta=str(int(worst["score"])), delta_color="inverse")

else:
    curr_score, delta = delta_str(df, selected_identity)
    curr_row   = view.sort_values("timestamp").iloc[-1]
    cols       = st.columns(5)
    cols[0].metric("Risk Score", curr_score, delta=delta, delta_color="inverse")
    cols[1].metric("Risk Level",  curr_row["level"])
    cols[2].metric("Email Exposure",  f"{int(curr_row.get('email_count', 0))} services",
                   delta=str(int(curr_row.get("email_score", 0))) + " pts", delta_color="off")
    cols[3].metric("Username Exposure", f"{int(curr_row.get('username_count', 0))} platforms",
                   delta=str(int(curr_row.get("username_score", 0))) + " pts", delta_color="off")
    cols[4].metric("Secrets Found",  int(curr_row.get("secrets_count", 0)),
                   delta=str(int(curr_row.get("secrets_score", 0))) + " pts", delta_color="off")

st.divider()

# ─── Charts ───────────────────────────────────────────────────────────────────

if selected_identity == "All":
    col_a, col_b = st.columns(2)

    with col_a:
        st.subheader("Risk Score Trend — All Identities")
        trend = (
            view.sort_values("timestamp")
                .pivot_table(index="timestamp", columns="identity_name", values="score", aggfunc="last")
                .ffill()
        )
        st.line_chart(trend, height=280)

    with col_b:
        st.subheader("Latest Risk Score by Identity")
        bar_df = (
            latest_per_id
            .set_index("identity_name")[["score"]]
            .sort_values("score", ascending=True)
        )
        st.bar_chart(bar_df, height=280, color="#6366f1")

else:
    col_a, col_b = st.columns(2)

    with col_a:
        st.subheader("Risk Score Trend")
        trend = view.sort_values("timestamp").set_index("timestamp")[["score"]]
        st.line_chart(trend, height=250)

    with col_b:
        st.subheader("Category Breakdown — Latest Audit")
        cat_df = pd.DataFrame({
            "Category": ["Email", "Username", "Secrets"],
            "Score":    [
                int(view.sort_values("timestamp").iloc[-1].get("email_score",    0)),
                int(view.sort_values("timestamp").iloc[-1].get("username_score", 0)),
                int(view.sort_values("timestamp").iloc[-1].get("secrets_score",  0)),
            ],
        }).set_index("Category")
        st.bar_chart(cat_df, height=250, color="#f59e0b")

st.divider()

# ─── Audit History Table ──────────────────────────────────────────────────────

st.subheader("Audit History")

display_cols = ["timestamp", "identity_name", "score", "level",
                "email_count", "username_count", "secrets_count"]
display_cols = [c for c in display_cols if c in view.columns]

table = view[display_cols].copy()
table["timestamp"] = table["timestamp"].dt.strftime("%Y-%m-%d %H:%M:%S")
table.columns = [c.replace("_", " ").title() for c in table.columns]

st.dataframe(
    table,
    use_container_width=True,
    hide_index=True,
)

st.divider()

# ─── Audit Detail ─────────────────────────────────────────────────────────────

st.subheader("Audit Detail")

audit_options = view.sort_values("timestamp", ascending=False).apply(
    lambda r: f"{r['timestamp'].strftime('%Y-%m-%d %H:%M')}  [{r['identity_name']}]  score={int(r['score'])}  {r['level']}",
    axis=1,
).tolist()

selected_audit = st.selectbox("Select audit record", audit_options, label_visibility="collapsed")

if selected_audit:
    idx   = audit_options.index(selected_audit)
    row   = view.sort_values("timestamp", ascending=False).iloc[idx]
    data  = json.loads(row["data"])

    c1, c2 = st.columns(2)
    with c1:
        st.markdown("**Email Findings**")
        if data.get("email", {}).get("found"):
            services = data["email"].get("services", [])
            st.success(f"{len(services)} services linked to this email")
            st.write(", ".join(services) if services else "—")
        else:
            st.info("No email exposure found")

        st.markdown("**Domain / WHOIS**")
        w = data.get("whois", {})
        if w.get("found"):
            st.write(f"Registrar: {w.get('registrar', '—')}")
            st.write(f"Created: {w.get('creation_date', '—')}")
            st.write(f"Expires: {w.get('expiry_date', '—')}")
        else:
            st.info("No domain data found")

    with c2:
        st.markdown("**Username Findings**")
        if data.get("username", {}).get("found"):
            platforms = data["username"].get("platforms", [])
            st.warning(f"{len(platforms)} platforms with matching username")
            st.write(", ".join(platforms) if platforms else "—")
        else:
            st.info("No username exposure found")

        st.markdown("**Secrets / Credentials**")
        s = data.get("secrets", {})
        if s.get("found"):
            items = s.get("items", [])
            st.error(f"{s.get('count', 0)} secret(s) — {s.get('high_severity', 0)} high-severity")
            for item in items[:5]:
                st.code(
                    f"[{item.get('severity','?')}] {item.get('detector','?')}  "
                    f"verified={item.get('verified',False)}  {item.get('redacted','')}"
                )
        else:
            st.info("No secrets found")

"""
dashboard/app.py
==================
Real-time cybersecurity monitoring dashboard built with Plotly Dash.
Displays live threat alerts, attack distribution, network health,
and simulation statistics.
"""

import json
import logging
import random
from pathlib import Path
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

# ─────────────────────────────────────────────
# Dash Layout & Callbacks
# ─────────────────────────────────────────────

def run_dashboard(host: str = "0.0.0.0", port: int = 8050, debug: bool = False):
    """Launch the Plotly Dash monitoring dashboard."""
    try:
        import dash
        from dash import dcc, html, dash_table, Input, Output
        import dash_bootstrap_components as dbc
        import plotly.graph_objects as go
        import plotly.express as px
        import pandas as pd
    except ImportError:
        logger.error(
            "Dashboard dependencies missing. "
            "Install with: pip install dash dash-bootstrap-components plotly"
        )
        return

    app = dash.Dash(
        __name__,
        external_stylesheets=[dbc.themes.CYBORG],
        title="AI Cybersecurity Digital Twin",
        suppress_callback_exceptions=True
    )

    # ── Layout ────────────────────────────────────
    app.layout = dbc.Container([
        # Header
        dbc.Row([
            dbc.Col(html.Div([
                html.H1("🛡️ AI Cybersecurity Digital Twin",
                        className="text-center text-info mt-3 mb-0 fw-bold"),
                html.P("Real-time Threat Monitoring & Attack Simulation Dashboard",
                       className="text-center text-secondary mb-3 fst-italic"),
            ]))
        ]),

        # KPI Cards
        dbc.Row([
            dbc.Col(_kpi_card("🔴 Active Threats", "active-threats", "danger"), md=3),
            dbc.Col(_kpi_card("🟡 Alerts (24h)", "alerts-24h", "warning"), md=3),
            dbc.Col(_kpi_card("🟢 Network Health", "net-health", "success"), md=3),
            dbc.Col(_kpi_card("🔵 Nodes Monitored", "nodes-count", "info"), md=3),
        ], className="mb-4 mt-2"),

        # Charts Row 1
        dbc.Row([
            dbc.Col(dbc.Card([
                dbc.CardHeader("Attack Type Distribution"),
                dbc.CardBody(dcc.Graph(id="attack-pie", config={"displayModeBar": False}))
            ], color="dark", outline=True), md=5),

            dbc.Col(dbc.Card([
                dbc.CardHeader("Threat Activity Timeline"),
                dbc.CardBody(dcc.Graph(id="activity-line", config={"displayModeBar": False}))
            ], color="dark", outline=True), md=7),
        ], className="mb-4"),

        # Charts Row 2
        dbc.Row([
            dbc.Col(dbc.Card([
                dbc.CardHeader("Severity Heatmap (Node × Hour)"),
                dbc.CardBody(dcc.Graph(id="severity-heatmap", config={"displayModeBar": False}))
            ], color="dark", outline=True), md=7),

            dbc.Col(dbc.Card([
                dbc.CardHeader("Detection Rate by Attack"),
                dbc.CardBody(dcc.Graph(id="detection-bar", config={"displayModeBar": False}))
            ], color="dark", outline=True), md=5),
        ], className="mb-4"),

        # Live Alerts Table
        dbc.Row([
            dbc.Col(dbc.Card([
                dbc.CardHeader("📋 Live Alert Feed"),
                dbc.CardBody(dash_table.DataTable(
                    id="alerts-table",
                    columns=[
                        {"name": "Time", "id": "time"},
                        {"name": "Type", "id": "type"},
                        {"name": "Severity", "id": "severity"},
                        {"name": "Source IP", "id": "source"},
                        {"name": "Target IP", "id": "target"},
                        {"name": "Detected", "id": "detected"},
                    ],
                    style_table={"overflowX": "auto"},
                    style_header={"backgroundColor": "#1a1a2e", "color": "#00d4ff", "fontWeight": "bold"},
                    style_cell={"backgroundColor": "#0d0d1a", "color": "#e0e0e0", "border": "1px solid #333"},
                    style_data_conditional=[
                        {"if": {"filter_query": '{severity} = "CRITICAL"'},
                         "backgroundColor": "#3d0000", "color": "#ff4444"},
                        {"if": {"filter_query": '{severity} = "HIGH"'},
                         "backgroundColor": "#2d1a00", "color": "#ffaa00"},
                    ],
                    page_size=8,
                ))
            ], color="dark", outline=True))
        ], className="mb-4"),

        # Auto-refresh
        dcc.Interval(id="interval", interval=2000, n_intervals=0),

    ], fluid=True)

    # ── Callbacks ─────────────────────────────────

    @app.callback(
        [
            Output("active-threats", "children"),
            Output("alerts-24h", "children"),
            Output("net-health", "children"),
            Output("nodes-count", "children"),
        ],
        Input("interval", "n_intervals")
    )
    def update_kpis(n):
        return (
            str(random.randint(2, 15)),
            str(random.randint(50, 300)),
            f"{random.randint(72, 99)}%",
            "50"
        )

    @app.callback(Output("attack-pie", "figure"), Input("interval", "n_intervals"))
    def update_pie(n):
        labels = ["DDoS", "Port Scan", "Brute Force", "SQLi", "MITM", "Ransomware", "Insider"]
        values = [random.randint(5, 40) for _ in labels]
        fig = go.Figure(go.Pie(
            labels=labels, values=values, hole=0.45,
            marker_colors=["#ff4444","#ff8800","#ffdd00","#00ccff","#aa44ff","#ff44aa","#44ff88"]
        ))
        fig.update_layout(template="plotly_dark", margin=dict(t=10, b=10, l=10, r=10),
                          legend=dict(font=dict(size=11)))
        return fig

    @app.callback(Output("activity-line", "figure"), Input("interval", "n_intervals"))
    def update_timeline(n):
        hours = [f"{h:02d}:00" for h in range(24)]
        benign = [random.randint(100, 500) for _ in hours]
        attacks = [random.randint(0, 80) for _ in hours]
        fig = go.Figure()
        fig.add_trace(go.Scatter(x=hours, y=benign, name="Benign Traffic",
                                  line=dict(color="#00ccff", width=2), fill="tozeroy"))
        fig.add_trace(go.Scatter(x=hours, y=attacks, name="Attack Traffic",
                                  line=dict(color="#ff4444", width=2), fill="tozeroy"))
        fig.update_layout(template="plotly_dark", margin=dict(t=10, b=30, l=30, r=10),
                          legend=dict(orientation="h", y=1.1))
        return fig

    @app.callback(Output("severity-heatmap", "figure"), Input("interval", "n_intervals"))
    def update_heatmap(n):
        nodes = [f"Node {i}" for i in range(1, 11)]
        hours = [f"{h:02d}h" for h in range(0, 24, 2)]
        z = [[random.randint(0, 10) for _ in hours] for _ in nodes]
        fig = go.Figure(go.Heatmap(
            z=z, x=hours, y=nodes,
            colorscale=[[0, "#0d0d2e"], [0.5, "#ff8800"], [1, "#ff0000"]],
            showscale=True
        ))
        fig.update_layout(template="plotly_dark", margin=dict(t=10, b=30, l=60, r=10))
        return fig

    @app.callback(Output("detection-bar", "figure"), Input("interval", "n_intervals"))
    def update_detection(n):
        attacks = ["DDoS", "Port Scan", "Brute Force", "SQLi", "MITM", "Ransomware", "Insider"]
        rates = [95, 70, 85, 75, 50, 80, 45]
        rates = [r + random.randint(-5, 5) for r in rates]
        colors = ["#44ff88" if r >= 75 else "#ffdd00" if r >= 60 else "#ff4444" for r in rates]
        fig = go.Figure(go.Bar(
            x=attacks, y=rates,
            marker_color=colors,
            text=[f"{r}%" for r in rates],
            textposition="outside"
        ))
        fig.update_layout(template="plotly_dark", yaxis=dict(range=[0, 110]),
                          margin=dict(t=10, b=30, l=40, r=10))
        return fig

    @app.callback(Output("alerts-table", "data"), Input("interval", "n_intervals"))
    def update_table(n):
        attack_types = ["PORT_SCAN", "BRUTE_FORCE", "DDOS", "SQL_INJECTION",
                        "MITM", "RANSOMWARE", "INSIDER_THREAT"]
        severities = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
        rows = []
        for _ in range(8):
            rows.append({
                "time": datetime.now(timezone.utc).strftime("%H:%M:%S"),
                "type": random.choice(attack_types),
                "severity": random.choice(severities),
                "source": f"10.0.{random.randint(0,9)}.{random.randint(1,254)}",
                "target": f"192.168.{random.randint(1,5)}.{random.randint(1,254)}",
                "detected": "✅ Yes" if random.random() > 0.3 else "❌ No",
            })
        return rows

    # ── Run ───────────────────────────────────────
    logger.info(f"Dashboard starting at http://{host}:{port}")
    app.run(host=host, port=port, debug=debug)


# ── Helpers ─────────────────────────────────────

def _kpi_card(title: str, value_id: str, color: str):
    """Build a styled KPI card component."""
    from dash import html
    import dash_bootstrap_components as dbc

    return dbc.Card([
        dbc.CardBody([
            html.P(title, className="card-title text-muted mb-1", style={"fontSize": "0.85rem"}),
            html.H3("--", id=value_id, className=f"text-{color} fw-bold mb-0"),
        ])
    ], color="dark", outline=True, className="text-center h-100")

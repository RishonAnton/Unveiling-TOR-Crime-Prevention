"""
Enhanced Streamlit Investigative Dashboard for TOR Metadata Correlation System.

Modern, detailed, and visually appealing dashboard with:
- Dark professional theme
- IP address displays (Guard, Exit, Middle nodes)
- Advanced visualizations
- Executive summary
- Detailed suspect information
- Interactive network graphs
"""

import json
from datetime import datetime
from pathlib import Path

import networkx as nx
import numpy as np
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import streamlit as st
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

# Page configuration
st.set_page_config(
    page_title="TOR Correlation Dashboard",
    page_icon="🔍",
    layout="wide",
    initial_sidebar_state="collapsed",  # Collapsed to reduce initial load
)

# Modern dark Themed CSS
st.markdown(
    """
    <style>
    /* Main theme colors */
    :root {
        --primary: #1E88E5;
        --secondary: #43A047;
        --accent: #FF6F00;
        --bg-dark: #0E1117;
        --bg-card: #262730;
        --text-light: #FAFAFA;
        --text-muted: #B0B0B0;
        --border: #3A3F4B;
    }
    
    /* Hide default Streamlit elements */
    #MainMenu {visibility: hidden;}
    footer {visibility: hidden;}
    header {visibility: hidden;}
    
    /* Main container */
    .main .block-container {
        padding-top: 2rem;
        padding-bottom: 2rem;
    }
    
    /* Header styling */
    .main-header {
        font-size: 3rem;
        font-weight: 800;
        background: linear-gradient(135deg, #1E88E5 0%, #43A047 100%);
        -webkit-background-clip: text;
        -webkit-text-fill-color: transparent;
        margin-bottom: 1.5rem;
        text-align: center;
    }
    
    /* Metric cards */
    .metric-card {
        background: linear-gradient(135deg, #262730 0%, #1E1E28 100%);
        padding: 1.5rem;
        border-radius: 12px;
        border: 1px solid #3A3F4B;
        box-shadow: 0 4px 6px rgba(0, 0, 0, 0.3);
        transition: transform 0.2s;
    }
    
    .metric-card:hover {
        transform: translateY(-2px);
        box-shadow: 0 6px 12px rgba(0, 0, 0, 0.4);
    }
    
    .metric-label {
        font-size: 0.85rem;
        color: #B0B0B0;
        text-transform: uppercase;
        letter-spacing: 0.5px;
        margin-bottom: 0.5rem;
    }
    
    .metric-value {
        font-size: 2rem;
        font-weight: 700;
        color: #1E88E5;
    }
    
    /* Info boxes */
    .info-box {
        background: linear-gradient(135deg, #1E3A5F 0%, #2D4A6F 100%);
        padding: 1.5rem;
        border-radius: 12px;
        border-left: 4px solid #1E88E5;
        margin: 1rem 0;
    }
    
    .warning-box {
        background: linear-gradient(135deg, #4A2C1A 0%, #5A3C2A 100%);
        padding: 1.5rem;
        border-radius: 12px;
        border-left: 4px solid #FF6F00;
        margin: 1rem 0;
    }
    
    /* IP address display */
    .ip-address {
        font-family: 'Courier New', monospace;
        background: #1E1E28;
        padding: 0.5rem 1rem;
        border-radius: 6px;
        border: 1px solid #3A3F4B;
        color: #43A047;
        font-weight: 600;
        display: inline-block;
        margin: 0.25rem;
    }
    
    /* Node type badges */
    .badge-guard {
        background: #43A047;
        color: white;
        padding: 0.25rem 0.75rem;
        border-radius: 12px;
        font-size: 0.75rem;
        font-weight: 600;
        display: inline-block;
    }
    
    .badge-exit {
        background: #E53935;
        color: white;
        padding: 0.25rem 0.75rem;
        border-radius: 12px;
        font-size: 0.75rem;
        font-weight: 600;
        display: inline-block;
    }
    
    .badge-middle {
        background: #1E88E5;
        color: white;
        padding: 0.25rem 0.75rem;
        border-radius: 12px;
        font-size: 0.75rem;
        font-weight: 600;
        display: inline-block;
    }
    
    /* Table styling */
    .dataframe {
        background: #262730;
        border-radius: 8px;
    }
    
    /* Sidebar */
    .css-1d391kg {
        background: #1E1E28;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_data(ttl=3600, max_entries=10)  # Cache for 1 hour, max 10 entries
def load_data():
    """Load all required data files with caching."""
    data = {}

    # Load TOR consensus (use latest file)
    consensus_path = Path("data/tor_consensus")
    consensus_files = sorted(consensus_path.glob("*.csv"), key=lambda p: p.stat().st_mtime, reverse=True)
    if consensus_files:
        data["consensus"] = pd.read_csv(consensus_files[0])
    else:
        data["consensus"] = None

    # Load correlation features
    correlation_path = Path("data/correlation/correlation_features.csv")
    if correlation_path.exists():
        try:
            correlation_df = pd.read_csv(correlation_path)
            if len(correlation_df) > 0:
                data["correlation"] = correlation_df
            else:
                data["correlation"] = None
        except:
            data["correlation"] = None
    else:
        data["correlation"] = None

    # Load ML metrics (try enhanced first, then regular)
    ml_enhanced_path = Path("data/ml_enhanced")
    ml_path = Path("data/ml")
    
    if (ml_enhanced_path / "metrics.json").exists():
        with open(ml_enhanced_path / "metrics.json", "r") as f:
            data["ml_metrics"] = json.load(f)
        data["ml_model_type"] = "Enhanced"
    elif (ml_path / "metrics.json").exists():
        with open(ml_path / "metrics.json", "r") as f:
            data["ml_metrics"] = json.load(f)
        data["ml_model_type"] = "Baseline"
    else:
        data["ml_metrics"] = None
        data["ml_model_type"] = None

    if (ml_enhanced_path / "feature_importance.json").exists():
        with open(ml_enhanced_path / "feature_importance.json", "r") as f:
            data["feature_importance"] = json.load(f)
    elif (ml_path / "feature_importance.json").exists():
        with open(ml_path / "feature_importance.json", "r") as f:
            data["feature_importance"] = json.load(f)
    else:
        data["feature_importance"] = None

    # Load exit events
    exit_events_path = Path("data/victim_logs/processed/processed_exit_events.json")
    if exit_events_path.exists():
        try:
            with open(exit_events_path, "r") as f:
                data["exit_events"] = json.load(f)
        except:
            data["exit_events"] = None
    else:
        data["exit_events"] = None

    return data


def display_executive_summary(data):
    """Display executive summary with key metrics."""
    st.markdown('<div class="main-header">🔍 TOR Metadata Correlation Dashboard</div>', unsafe_allow_html=True)
    
    consensus_df = data.get("consensus")
    correlation_df = data.get("correlation")
    ml_metrics = data.get("ml_metrics")
    
    # Key metrics
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        total_relays = len(consensus_df) if consensus_df is not None else 0
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-label">Total Relays</div>
            <div class="metric-value">{total_relays:,}</div>
        </div>
        """, unsafe_allow_html=True)
    
    with col2:
        guard_count = len(consensus_df[consensus_df["is_guard"] == True]) if consensus_df is not None and "is_guard" in consensus_df.columns else 0
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-label">Guard Nodes</div>
            <div class="metric-value">{guard_count:,}</div>
        </div>
        """, unsafe_allow_html=True)
    
    with col3:
        exit_count = len(consensus_df[consensus_df["is_exit"] == True]) if consensus_df is not None and "is_exit" in consensus_df.columns else 0
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-label">Exit Nodes</div>
            <div class="metric-value">{exit_count:,}</div>
        </div>
        """, unsafe_allow_html=True)
    
    with col4:
        correlations = len(correlation_df) if correlation_df is not None else 0
        st.markdown(f"""
        <div class="metric-card">
            <div class="metric-label">Correlations</div>
            <div class="metric-value">{correlations:,}</div>
        </div>
        """, unsafe_allow_html=True)
    
    # ML Performance metrics
    if ml_metrics:
        st.markdown("---")
        st.subheader("📊 ML Model Performance")
        col1, col2, col3, col4 = st.columns(4)
        
        with col1:
            roc_auc = ml_metrics.get("roc_auc", 0)
            st.metric("ROC-AUC", f"{roc_auc:.3f}", help="Overall model performance")
        
        with col2:
            precision = ml_metrics.get("precision", 0)
            st.metric("Precision", f"{precision:.3f}", help="Accuracy of positive predictions")
        
        with col3:
            recall = ml_metrics.get("recall", 0)
            st.metric("Recall", f"{recall:.3f}", help="Coverage of positive cases")
        
        with col4:
            f1 = ml_metrics.get("f1_score", 0)
            st.metric("F1-Score", f"{f1:.3f}", help="Balanced performance metric")
        
        if data.get("ml_model_type") == "Enhanced":
            st.success("✅ Using Enhanced ML Model (XGBoost + Feature Engineering)")


def display_disclaimer():
    """Display ethical disclaimer."""
    st.markdown(
        """
        <div class="warning-box">
        <strong>⚠️ IMPORTANT DISCLAIMER:</strong><br>
        Correlation increases confidence; it does not prove identity.<br>
        ML output is probabilistic. Final attribution requires human investigation.<br>
        This tool assists investigators, not replaces them.
        </div>
        """,
        unsafe_allow_html=True,
    )


@st.cache_data(ttl=3600)  # Cache for 1 hour
def _build_topology_graph(sample_df, show_guards, show_exits, show_middles):
    """Build NetworkX graph - cached for performance."""
    G = nx.DiGraph()
    
    # Add nodes with IP addresses
    for _, row in sample_df.iterrows():
        node_id = row.get("fingerprint", f"node_{len(G.nodes)}")
        nickname = row.get("nickname", "Unknown")
        # Handle IP address - could be empty string, None, or NaN
        ip_address = row.get("ip_address", "")
        if ip_address is None or (isinstance(ip_address, float) and pd.isna(ip_address)) or ip_address == "":
            ip_address = "N/A"
        else:
            ip_address = str(ip_address).strip()
        
        # Handle port - could be None or NaN
        orport = row.get("orport", None)
        if orport is None or (isinstance(orport, float) and pd.isna(orport)):
            orport = 0
        else:
            orport = int(orport) if isinstance(orport, (int, float)) else 0
        
        bandwidth = row.get("bandwidth", 0)
        is_exit = row.get("is_exit", False)
        is_guard = row.get("is_guard", False)
        
        # Determine node type
        if is_guard:
            node_type = "guard"
        elif is_exit:
            node_type = "exit"
        else:
            node_type = "middle"
        
        G.add_node(
            node_id,
            nickname=nickname,
            ip_address=ip_address,
            orport=orport,
            bandwidth=bandwidth,
            node_type=node_type,
            is_exit=is_exit,
            is_guard=is_guard,
        )
    
    # Add edges (simplified topology - Guard → Middle → Exit)
    guards = [n for n, d in G.nodes(data=True) if d.get("is_guard", False)]
    middles = [n for n, d in G.nodes(data=True) if d.get("node_type") == "middle"]
    exits = [n for n, d in G.nodes(data=True) if d.get("is_exit", False)]
    
    # Connect guards to middles (TOR circuit: Guard → Middle)
    guard_limit = min(20, len(guards))  # Reduced from 30
    middle_limit = min(15, len(middles))  # Reduced from 20
    exit_limit = min(15, len(exits))  # Reduced from 20
    
    for guard in guards[:guard_limit]:
        for middle in middles[:middle_limit]:
            if guard != middle:
                G.add_edge(guard, middle, weight=0.5, edge_type="guard_to_middle")
    
    # Connect middles to exits (TOR circuit: Middle → Exit)
    for middle in middles[:middle_limit]:
        for exit_node in exits[:exit_limit]:
            if middle != exit_node:
                G.add_edge(middle, exit_node, weight=0.7, edge_type="middle_to_exit")
    
    # Also connect guards directly to exits (for visualization completeness)
    for guard in guards[:min(10, len(guards))]:  # Reduced from 15
        for exit_node in exits[:min(8, len(exits))]:  # Reduced from 10
            if guard != exit_node:
                G.add_edge(guard, exit_node, weight=0.3, edge_type="direct_path")
    
    return G


def visualize_tor_topology_enhanced(consensus_df: pd.DataFrame, correlation_df: pd.DataFrame = None):
    """Enhanced 3D TOR topology visualization with IP addresses."""
    st.subheader("🌐 TOR Network Topology")
    
    if consensus_df is None or len(consensus_df) == 0:
        st.warning("No TOR consensus data available.")
        return
    
    try:
        # Filter controls
        col1, col2, col3 = st.columns(3)
        with col1:
            show_guards = st.checkbox("Show Guard Nodes", value=True)
        with col2:
            show_exits = st.checkbox("Show Exit Nodes", value=True)
        with col3:
            show_middles = st.checkbox("Show Middle Nodes", value=False)
        
        # Sample nodes for visualization - reduced default to prevent performance issues
        sample_size = st.slider("Node Sample Size", 50, 300, 150, 50)  # Reduced max from 500 to 300, default from 200 to 150
        
        # Filter by node type - use direct column access
        filtered_df = consensus_df.copy()
        
        if "is_guard" in filtered_df.columns:
            if not show_guards:
                filtered_df = filtered_df[filtered_df["is_guard"] == False]
        
        if "is_exit" in filtered_df.columns:
            if not show_exits:
                filtered_df = filtered_df[filtered_df["is_exit"] == False]
        
        if not show_middles:
            # Show only guards and exits if middles are hidden
            if "is_guard" in filtered_df.columns and "is_exit" in filtered_df.columns:
                filtered_df = filtered_df[
                    (filtered_df["is_guard"] == True) | 
                    (filtered_df["is_exit"] == True)
                ]
        
        sample_df = filtered_df.sample(n=min(sample_size, len(filtered_df)), random_state=42)
        
        # Build graph using cached function
        G = _build_topology_graph(sample_df, show_guards, show_exits, show_middles)
        
        if len(G.nodes()) == 0:
            st.warning("No nodes to display with current filters.")
            return
        
        # 3D Layout using spring layout - reduced iterations for performance
        with st.spinner("🔄 Computing 3D layout..."):
            pos = nx.spring_layout(G, k=1.5, iterations=30, seed=42, dim=3)  # Reduced iterations from 50 to 30
        
        # Extract coordinates
        x_nodes = [pos[node][0] for node in G.nodes()]
        y_nodes = [pos[node][1] for node in G.nodes()]
        z_nodes = [pos[node][2] for node in G.nodes()]
        
        # Create edge traces
        edge_x = []
        edge_y = []
        edge_z = []
        for edge in G.edges():
            x0, y0, z0 = pos[edge[0]]
            x1, y1, z1 = pos[edge[1]]
            edge_x.extend([x0, x1, None])
            edge_y.extend([y0, y1, None])
            edge_z.extend([z0, z1, None])
        
        # Create edge traces with different colors for different path types
        edge_trace = go.Scatter3d(
            x=edge_x, y=edge_y, z=edge_z,
            mode='lines',
            line=dict(width=1.5, color='rgba(125, 125, 125, 0.4)'),
            hoverinfo='none',
            showlegend=False,
            name='Network Connections',
        )
        
        # Node traces by type with IP addresses
        node_traces = []
        node_types = {
            "guard": {"color": "#43A047", "symbol": "circle", "name": "Guard Nodes"},
            "exit": {"color": "#E53935", "symbol": "square", "name": "Exit Nodes"},
            "middle": {"color": "#1E88E5", "symbol": "diamond", "name": "Middle Nodes"},
        }
        
        for node_type, style in node_types.items():
            nodes = [n for n, d in G.nodes(data=True) if d.get("node_type") == node_type]
            if not nodes:
                continue
            
            node_x = [pos[node][0] for node in nodes]
            node_y = [pos[node][1] for node in nodes]
            node_z = [pos[node][2] for node in nodes]
            
            # Create hover text with IP addresses
            hover_texts = []
            for node in nodes:
                node_data = G.nodes[node]
                ip = node_data.get("ip_address", "N/A")
                port = node_data.get("orport", 0)
                nickname = node_data.get("nickname", "Unknown")
                bandwidth = node_data.get("bandwidth", 0)
                # Format IP:Port if both are available
                if ip != "N/A" and port != 0:
                    ip_display = f"{ip}:{port}"
                elif ip != "N/A":
                    ip_display = ip
                else:
                    ip_display = "N/A"
                hover_texts.append(
                    f"<b>{nickname}</b><br>"
                    f"Type: {node_type.upper()}<br>"
                    f"IP: <span style='color: #43A047'>{ip_display}</span><br>"
                    f"Bandwidth: {bandwidth:,} bytes"
                )
            
            node_size = [
                max(5, min(25, G.nodes[node].get("bandwidth", 0) / 5000))
                for node in nodes
            ]
            
            trace = go.Scatter3d(
                x=node_x, y=node_y, z=node_z,
                mode='markers',
                name=style["name"],
                marker=dict(
                    size=node_size,
                    color=style["color"],
                    symbol=style["symbol"],
                    line=dict(width=1, color='white'),
                    opacity=0.8,
                ),
                text=hover_texts,
                hoverinfo='text',
            )
            node_traces.append(trace)
        
        # Create figure
        fig = go.Figure(data=[edge_trace] + node_traces)
        
        fig.update_layout(
            title=dict(
                text="TOR Network Topology (3D Visualization)",
                font=dict(size=20, color="#FAFAFA")
            ),
            scene=dict(
                xaxis=dict(showbackground=False, showgrid=False, zeroline=False, showticklabels=False, title=""),
                yaxis=dict(showbackground=False, showgrid=False, zeroline=False, showticklabels=False, title=""),
                zaxis=dict(showbackground=False, showgrid=False, zeroline=False, showticklabels=False, title=""),
                bgcolor="#0E1117",
            ),
            paper_bgcolor="#0E1117",
            plot_bgcolor="#0E1117",
            font=dict(color="#FAFAFA"),
            height=700,
            showlegend=True,
            legend=dict(
                bgcolor="#262730",
                bordercolor="#3A3F4B",
                borderwidth=1,
            ),
        )
        
        st.plotly_chart(fig, width='stretch')
        
        # Node details table
        st.subheader("📋 Node Details")
        
        # Create detailed table
        node_details = []
        for node_id, node_data in G.nodes(data=True):
            ip = node_data.get("ip_address", "N/A")
            port = node_data.get("orport", 0)
            # Format IP:Port if both are available
            if ip != "N/A" and port != 0:
                ip_display = f"{ip}:{port}"
            elif ip != "N/A":
                ip_display = ip
            else:
                ip_display = "N/A"
            
            node_details.append({
                "Nickname": node_data.get("nickname", "Unknown"),
                "Type": node_data.get("node_type", "unknown").upper(),
                "IP Address": ip_display,
                "Bandwidth": f"{node_data.get('bandwidth', 0):,}",
                "Fingerprint": node_id[:16] + "..." if len(node_id) > 16 else node_id,
            })
        
        details_df = pd.DataFrame(node_details)
        st.dataframe(
            details_df,
            width='stretch',
            hide_index=True,
            height=400,
        )
    except Exception as e:
        st.error(f"Error rendering topology: {str(e)}")
        st.info("Try reducing the node sample size or adjusting filters.")


def visualize_timeline_enhanced(correlation_df: pd.DataFrame, exit_events: list = None):
    """Enhanced interactive timeline with multiple tracks - optimized for performance."""
    st.subheader("⏱️ Timeline Reconstruction")
    
    if correlation_df is None or len(correlation_df) == 0:
        st.warning("No correlation data available for timeline.")
        return
    
    try:
        # Parse timestamps
        correlation_df = correlation_df.copy()
        correlation_df["exit_timestamp"] = pd.to_datetime(
            correlation_df["exit_timestamp"], errors="coerce"
        )
        correlation_df["suspect_timestamp"] = pd.to_datetime(
            correlation_df["suspect_timestamp"], errors="coerce"
        )
        
        # Remove rows with invalid timestamps
        correlation_df = correlation_df[
            correlation_df["exit_timestamp"].notna() & 
            correlation_df["suspect_timestamp"].notna()
        ]
        
        if len(correlation_df) == 0:
            st.warning("No valid timestamp data available.")
            return
        
        # Controls
        col1, col2 = st.columns(2)
        with col1:
            time_window = st.slider(
                "Time Window (minutes)",
                min_value=1,
                max_value=120,
                value=30,
                help="Window size for aligning exit events with suspect activity",
                key="timeline_time_window"
            )
        with col2:
            min_correlation = st.slider(
                "Minimum Correlation Score",
                min_value=0.0,
                max_value=1.0,
                value=0.3,
                step=0.1,
                key="timeline_min_corr"
            )
        
        # Filter data
        time_diff = (
            correlation_df["exit_timestamp"] - correlation_df["suspect_timestamp"]
        ).abs()
        filtered_df = correlation_df[
            (time_diff.dt.total_seconds() <= time_window * 60) &
            (correlation_df["correlation_score"] >= min_correlation)
        ].copy()
        
        if len(filtered_df) == 0:
            st.info("No events found within selected filters.")
            return
        
        # Limit data size to prevent performance issues
        max_events = 500
        if len(filtered_df) > max_events:
            filtered_df = filtered_df.nlargest(max_events, "correlation_score")
            st.info(f"Showing top {max_events} events by correlation score (out of {len(correlation_df)} total)")
        
        # Create Gantt-style timeline
        fig = go.Figure()
        
        # Track 1: Exit Events - batch processing
        exit_times = filtered_df["exit_timestamp"].tolist()
        exit_labels = []
        exit_scores = filtered_df["correlation_score"].values
        
        for idx, row in filtered_df.iterrows():
            ip = row.get("exit_ip", None)
            port = row.get("exit_port", None)
            
            if ip is None or (isinstance(ip, float) and pd.isna(ip)):
                ip = "Unknown"
            else:
                ip = str(ip)
            
            if port is None or (isinstance(port, float) and pd.isna(port)):
                port = 0
            else:
                port = int(port) if isinstance(port, (int, float)) else port
            
            if ip != "Unknown" and port != 0:
                exit_labels.append(f"{ip}:{port}")
            elif ip != "Unknown":
                exit_labels.append(ip)
            else:
                exit_labels.append("Unknown")
        
        fig.add_trace(go.Scatter(
            x=exit_times,
            y=[1] * len(filtered_df),
            mode='markers',
            name='Exit Events',
            marker=dict(
                size=10 + exit_scores * 10,  # Size based on correlation
                color=exit_scores,
                colorscale='Reds',
                showscale=True,
                colorbar=dict(title="Correlation", x=1.02),
                line=dict(width=1, color='white'),
                opacity=0.8
            ),
            text=exit_labels,
            hovertemplate="<b>Exit Event</b><br>IP: %{text}<br>Time: %{x}<br>Correlation: %{marker.color:.3f}<extra></extra>",
        ))
        
        # Track 2: Suspect Activity - batch processing
        suspect_times = filtered_df["suspect_timestamp"].tolist()
        suspect_ids = filtered_df["suspect_id"].tolist()
        
        fig.add_trace(go.Scatter(
            x=suspect_times,
            y=[2] * len(filtered_df),
            mode='markers',
            name='Suspect Activity',
            marker=dict(
                size=10 + exit_scores * 10,
                color=exit_scores,
                colorscale='Blues',
                showscale=False,
                line=dict(width=1, color='white'),
                opacity=0.8
            ),
            text=suspect_ids,
            hovertemplate="<b>Suspect Activity</b><br>ID: %{text}<br>Time: %{x}<br>Correlation: %{marker.color:.3f}<extra></extra>",
        ))
        
        # Track 3: Burst Events
        burst_df = filtered_df[filtered_df.get("burst_similarity", 0) > 0.5]
        if len(burst_df) > 0:
            fig.add_trace(go.Scatter(
                x=burst_df["exit_timestamp"],
                y=[1.5] * len(burst_df),
                mode='markers',
                name='Burst Events',
                marker=dict(
                    size=15,
                    color='#FF6F00',
                    symbol='star',
                    line=dict(width=2, color='white'),
                    opacity=0.9
                ),
                hovertemplate="<b>Burst Event</b><br>Time: %{x}<extra></extra>",
            ))
        
        # Add correlation lines - BATCHED to reduce trace count
        # Group lines by correlation score ranges for better performance
        if len(filtered_df) <= 100:  # Only show lines if dataset is small
            line_x = []
            line_y = []
            for _, row in filtered_df.iterrows():
                line_x.extend([row["exit_timestamp"], row["suspect_timestamp"], None])
                line_y.extend([1, 2, None])
            
            fig.add_trace(go.Scatter(
                x=line_x,
                y=line_y,
                mode='lines',
                name='Correlations',
                line=dict(
                    width=1,
                    color='rgba(30, 136, 229, 0.3)',
                ),
                hoverinfo='skip',
                showlegend=False,
            ))
        else:
            st.caption("⚠️ Correlation lines hidden for performance (too many events). Use filters to reduce dataset size.")
        
        fig.update_layout(
            title=dict(
                text="Timeline: Exit Events ↔ Suspect Activity",
                font=dict(size=18, color="#FAFAFA")
            ),
            xaxis=dict(
                title=dict(text="Time", font=dict(color="#FAFAFA")),
                gridcolor="#3A3F4B",
                tickfont=dict(color="#B0B0B0"),
            ),
            yaxis=dict(
                tickmode="array",
                tickvals=[1, 1.5, 2],
                ticktext=["Exit Events", "Bursts", "Suspect Activity"],
                gridcolor="#3A3F4B",
                title=dict(font=dict(color="#FAFAFA")),
                tickfont=dict(color="#B0B0B0"),
            ),
            height=500,
            hovermode="closest",
            paper_bgcolor="#0E1117",
            plot_bgcolor="#1E1E28",
            font=dict(color="#FAFAFA"),
            legend=dict(
                bgcolor="#262730",
                bordercolor="#3A3F4B",
                borderwidth=1,
            ),
        )
        
        st.plotly_chart(fig, width='stretch', use_container_width=True)
        
        # Summary statistics
        col1, col2, col3, col4 = st.columns(4)
        with col1:
            st.metric("Total Events", len(filtered_df))
        with col2:
            st.metric("Burst Events", len(burst_df))
        with col3:
            avg_correlation = filtered_df["correlation_score"].mean()
            st.metric("Avg Correlation", f"{avg_correlation:.3f}")
        with col4:
            max_correlation = filtered_df["correlation_score"].max()
            st.metric("Max Correlation", f"{max_correlation:.3f}")
            
    except Exception as e:
        st.error(f"Error rendering timeline: {str(e)}")
        import traceback
        st.code(traceback.format_exc())


def display_suspect_ranking_enhanced(correlation_df: pd.DataFrame, consensus_df: pd.DataFrame, ml_metrics: dict = None):
    """Enhanced suspect ranking with IP addresses and detailed information."""
    st.subheader("🎯 Suspect Confidence Ranking")
    
    if correlation_df is None or len(correlation_df) == 0:
        st.warning("No correlation data available for ranking.")
        return
    
    # Filters
    col1, col2, col3 = st.columns(3)
    with col1:
        min_confidence = st.slider("Min Confidence", 0.0, 1.0, 0.0, 0.1)
    with col2:
        top_n = st.slider("Top N Suspects", 5, 50, 20, 5)
    with col3:
        sort_by = st.selectbox("Sort By", ["Confidence", "Time Alignment", "Traffic Similarity", "Guard Overlap"])
    
    # Group by suspect_id and aggregate
    agg_dict = {
        "correlation_score": "max",
        "time_alignment_score": "mean",
        "traffic_volume_similarity": "mean",
        "guard_overlap_probability": "mean",
    }
    
    # Add exit_ip and exit_port if they exist in the dataframe
    if "exit_ip" in correlation_df.columns:
        agg_dict["exit_ip"] = "first"
    if "exit_port" in correlation_df.columns:
        agg_dict["exit_port"] = "first"
    
    # Add PCAP features if available
    pcap_features = ["pcap_interarrival_similarity", "pcap_flow_duration_similarity", 
                     "pcap_packet_count_similarity", "pcap_directionality_similarity", 
                     "pcap_burst_density_similarity"]
    for feat in pcap_features:
        if feat in correlation_df.columns:
            agg_dict[feat] = "mean"
    
    ranking_df = (
        correlation_df.groupby("suspect_id")
        .agg(agg_dict)
        .reset_index()
        .sort_values("correlation_score", ascending=False)
    )
    
    ranking_df["rank"] = range(1, len(ranking_df) + 1)
    ranking_df = ranking_df.rename(columns={"correlation_score": "confidence_score"})
    
    # Filter by min confidence
    ranking_df = ranking_df[ranking_df["confidence_score"] >= min_confidence]
    
    # Sort
    if sort_by == "Time Alignment":
        ranking_df = ranking_df.sort_values("time_alignment_score", ascending=False)
    elif sort_by == "Traffic Similarity":
        ranking_df = ranking_df.sort_values("traffic_volume_similarity", ascending=False)
    elif sort_by == "Guard Overlap":
        ranking_df = ranking_df.sort_values("guard_overlap_probability", ascending=False)
    
    ranking_df = ranking_df.head(top_n)
    
    # Display with IP addresses
    st.markdown(f"**Showing top {len(ranking_df)} suspects**")
    
    # Create detailed display
    for idx, row in ranking_df.iterrows():
        with st.expander(f"#{int(row['rank'])} {row['suspect_id']} - Confidence: {row['confidence_score']:.3f}"):
            col1, col2 = st.columns(2)
            
            with col1:
                st.markdown("**Exit Node Information**")
                # Get exit IP and port - handle different possible column names
                exit_ip = row.get("exit_ip", None)
                if exit_ip is None or (isinstance(exit_ip, float) and pd.isna(exit_ip)):
                    exit_ip = "N/A"
                else:
                    exit_ip = str(exit_ip)
                
                exit_port = row.get("exit_port", None)
                if exit_port is None or (isinstance(exit_port, float) and pd.isna(exit_port)):
                    exit_port = "N/A"
                else:
                    exit_port = str(int(exit_port)) if isinstance(exit_port, (int, float)) else str(exit_port)
                
                st.markdown(f"**Exit IP:** <span class='ip-address'>{exit_ip}</span>", unsafe_allow_html=True)
                st.markdown(f"**Exit Port:** {exit_port}")
                if exit_ip != "N/A" and exit_port != "N/A":
                    st.markdown(f"**Full Address:** <span class='ip-address'>{exit_ip}:{exit_port}</span>", unsafe_allow_html=True)
                
                # Find guard nodes - check if we have guard fingerprints in correlation data
                # Note: Guard node info might be in suspect metadata, not correlation_df
                # For now, show guard overlap probability
                guard_overlap = row.get("guard_overlap_probability", 0)
                st.markdown(f"**Guard Overlap Probability:** {guard_overlap:.3f}")
                
                # Try to find guard nodes from consensus based on high guard overlap
                if consensus_df is not None and guard_overlap > 0.5:
                    # Get guard nodes from consensus
                    guards = consensus_df[consensus_df.get("is_guard", False) == True]
                    if len(guards) > 0 and "ip_address" in guards.columns:
                        st.markdown("**Sample Guard Nodes (High Overlap):**")
                        for _, guard_row in guards.head(3).iterrows():
                            guard_ip = guard_row.get("ip_address", "N/A")
                            guard_nickname = guard_row.get("nickname", "Unknown")
                            st.markdown(f"- {guard_nickname}: <span class='ip-address'>{guard_ip}</span>", unsafe_allow_html=True)
            
            with col2:
                st.markdown("**Correlation Features**")
                st.metric("Time Alignment", f"{row.get('time_alignment_score', 0):.3f}")
                st.metric("Traffic Similarity", f"{row.get('traffic_volume_similarity', 0):.3f}")
                st.metric("Guard Overlap", f"{row.get('guard_overlap_probability', 0):.3f}")
                
                # PCAP features if available
                if any(feat in row.index for feat in pcap_features):
                    st.markdown("**PCAP Features**")
                    for feat in pcap_features:
                        if feat in row.index:
                            feat_name = feat.replace("pcap_", "").replace("_", " ").title()
                            st.metric(feat_name, f"{row[feat]:.3f}")
    
    # Summary table
    st.subheader("📊 Summary Table")
    display_cols = ["rank", "suspect_id", "confidence_score", "time_alignment_score", 
                    "traffic_volume_similarity", "guard_overlap_probability"]
    # Add exit_ip and exit_port if they exist
    if "exit_ip" in ranking_df.columns:
        display_cols.append("exit_ip")
    if "exit_port" in ranking_df.columns:
        display_cols.append("exit_port")
    display_cols = [col for col in display_cols if col in ranking_df.columns]
    
    # Format the display dataframe to show IP:Port if both exist
    display_df = ranking_df[display_cols].copy()
    if "exit_ip" in display_df.columns and "exit_port" in display_df.columns:
        display_df["Exit Address"] = display_df.apply(
            lambda row: f"{row['exit_ip']}:{row['exit_port']}" 
            if pd.notna(row.get("exit_ip")) and pd.notna(row.get("exit_port")) 
            else f"{row.get('exit_ip', 'N/A')}" if pd.notna(row.get("exit_ip")) 
            else "N/A",
            axis=1
        )
        # Remove individual columns and keep combined
        if "exit_ip" in display_df.columns:
            display_df = display_df.drop(columns=["exit_ip"])
        if "exit_port" in display_df.columns:
            display_df = display_df.drop(columns=["exit_port"])
    else:
        display_df = ranking_df[display_cols]
    
    st.dataframe(
        display_df,
        width='stretch',
        hide_index=True,
        height=400,
    )
    
    st.caption(
        "⚠️ These scores indicate likelihood, not identity. Final attribution requires human investigation."
    )


def visualize_feature_contribution_enhanced(feature_importance: dict):
    """Enhanced feature importance visualization."""
    st.subheader("📈 Feature Contribution Analysis")
    
    if feature_importance is None or len(feature_importance) == 0:
        st.warning("No feature importance data available.")
        return
    
    # Sort features
    sorted_features = sorted(
        feature_importance.items(), key=lambda x: x[1], reverse=True
    )
    
    features = [f[0] for f in sorted_features]
    importances = [f[1] for f in sorted_features]
    
    # Create horizontal bar chart
    fig = go.Figure()
    
    # Color by category
    colors_map = []
    for feat in features:
        if "pcap" in feat.lower():
            colors_map.append("#FF6F00")  # Orange for PCAP
        elif "time" in feat.lower():
            colors_map.append("#1E88E5")  # Blue for time
        elif "traffic" in feat.lower() or "volume" in feat.lower():
            colors_map.append("#43A047")  # Green for traffic
        elif "guard" in feat.lower():
            colors_map.append("#9C27B0")  # Purple for guard
        elif "burst" in feat.lower():
            colors_map.append("#E53935")  # Red for burst
        else:
            colors_map.append("#B0B0B0")  # Gray for others
    
    fig.add_trace(go.Bar(
        y=features,
        x=importances,
        orientation='h',
        marker=dict(
            color=colors_map,
            line=dict(width=1, color='white')
        ),
        text=[f"{imp:.4f}" for imp in importances],
        textposition="outside",
    ))
    
    fig.update_layout(
        title=dict(
            text="Feature Importance (Contribution to ML Confidence)",
            font=dict(size=18, color="#FAFAFA")
        ),
        xaxis=dict(
            title=dict(text="Importance Score", font=dict(color="#FAFAFA")),
            gridcolor="#3A3F4B",
            tickfont=dict(color="#B0B0B0"),
        ),
        yaxis=dict(
            title=dict(text="Feature", font=dict(color="#FAFAFA")),
            gridcolor="#3A3F4B",
            tickfont=dict(color="#B0B0B0"),
        ),
        height=max(400, len(features) * 25),
        paper_bgcolor="#0E1117",
        plot_bgcolor="#1E1E28",
        font=dict(color="#FAFAFA"),
    )
    
    st.plotly_chart(fig, width='stretch')
    
    # Feature categories
    st.subheader("📊 Feature Categories")
    col1, col2, col3 = st.columns(3)
    
    pcap_features = [f for f in features if "pcap" in f.lower()]
    time_features = [f for f in features if "time" in f.lower()]
    traffic_features = [f for f in features if "traffic" in f.lower() or "volume" in f.lower()]
    
    with col1:
        st.markdown(f"**PCAP Features:** {len(pcap_features)}")
        for feat in pcap_features[:5]:
            st.text(f"  • {feat}")
    
    with col2:
        st.markdown(f"**Time Features:** {len(time_features)}")
        for feat in time_features[:5]:
            st.text(f"  • {feat}")
    
    with col3:
        st.markdown(f"**Traffic Features:** {len(traffic_features)}")
        for feat in traffic_features[:5]:
            st.text(f"  • {feat}")


def display_node_details(consensus_df: pd.DataFrame):
    """Display detailed node information with IP addresses."""
    st.subheader("🔍 Node Details & IP Addresses")
    
    if consensus_df is None or len(consensus_df) == 0:
        st.warning("No consensus data available.")
        return
    
    # Filters
    col1, col2, col3 = st.columns(3)
    with col1:
        node_type_filter = st.selectbox("Node Type", ["All", "Guard", "Exit", "Middle"])
    with col2:
        min_bandwidth = st.number_input("Min Bandwidth", 0, 1000000, 0)
    with col3:
        search_term = st.text_input("Search (Nickname/IP)", "")
    
    # Filter data
    filtered_df = consensus_df.copy()
    
    if node_type_filter == "Guard":
        filtered_df = filtered_df[filtered_df.get("is_guard", False) == True]
    elif node_type_filter == "Exit":
        filtered_df = filtered_df[filtered_df.get("is_exit", False) == True]
    elif node_type_filter == "Middle":
        filtered_df = filtered_df[
            (filtered_df.get("is_guard", False) == False) &
            (filtered_df.get("is_exit", False) == False)
        ]
    
    if min_bandwidth > 0:
        filtered_df = filtered_df[filtered_df.get("bandwidth", 0) >= min_bandwidth]
    
    if search_term:
        mask = (
            filtered_df.get("nickname", "").str.contains(search_term, case=False, na=False) |
            filtered_df.get("ip_address", "").astype(str).str.contains(search_term, case=False, na=False)
        )
        filtered_df = filtered_df[mask]
    
    # Display table
    display_cols = ["nickname", "fingerprint", "ip_address", "orport", "bandwidth", "is_guard", "is_exit"]
    display_cols = [col for col in display_cols if col in filtered_df.columns]
    
    # Format display
    display_df = filtered_df[display_cols].copy()
    if "is_guard" in display_df.columns:
        display_df["Type"] = display_df.apply(
            lambda row: "🛡️ Guard" if row.get("is_guard") else ("🚪 Exit" if row.get("is_exit") else "🔷 Middle"),
            axis=1
        )
    
    st.dataframe(
        display_df,
        width='stretch',
        hide_index=True,
        height=500,
    )
    
    st.info(f"Showing {len(filtered_df)} of {len(consensus_df)} nodes")


def analyze_exit_to_guard_paths(exit_ip: str, consensus_df: pd.DataFrame, correlation_df: pd.DataFrame = None):
    """Analyze potential guard nodes for a given exit node based on correlation data."""
    if consensus_df is None or len(consensus_df) == 0:
        return pd.DataFrame()
    
    # Get guard nodes from consensus
    if "is_guard" not in consensus_df.columns:
        return pd.DataFrame()
    
    guards = consensus_df[consensus_df["is_guard"] == True].copy()
    if len(guards) == 0:
        return pd.DataFrame()
    
    # Initialize path_score column
    guards["path_score"] = 0.0
    
    # If correlation data is available, use guard overlap scores
    if correlation_df is not None and "exit_ip" in correlation_df.columns:
        # Find correlations involving this exit IP
        exit_correlations = correlation_df[correlation_df["exit_ip"] == exit_ip]
        if len(exit_correlations) > 0:
            # Get average guard overlap for this exit
            avg_guard_overlap = exit_correlations.get("guard_overlap_probability", pd.Series([0])).mean()
            
            # Score guards based on bandwidth and stability (higher = more likely)
            max_bw = guards.get("bandwidth", pd.Series([0])).max()
            if max_bw > 0:
                guards["path_score"] = (
                    guards.get("bandwidth", 0) / max_bw * 0.5 +
                    guards.get("stability_score", 0) * 0.3 +
                    avg_guard_overlap * 0.2
                )
            else:
                guards["path_score"] = (
                    guards.get("stability_score", 0) * 0.7 +
                    avg_guard_overlap * 0.3
                )
        else:
            max_bw = guards.get("bandwidth", pd.Series([0])).max()
            if max_bw > 0:
                guards["path_score"] = (
                    guards.get("bandwidth", 0) / max_bw * 0.6 +
                    guards.get("stability_score", 0) * 0.4
                )
            else:
                guards["path_score"] = guards.get("stability_score", 0)
    else:
        max_bw = guards.get("bandwidth", pd.Series([0])).max()
        if max_bw > 0:
            guards["path_score"] = (
                guards.get("bandwidth", 0) / max_bw * 0.6 +
                guards.get("stability_score", 0) * 0.4
            )
        else:
            guards["path_score"] = guards.get("stability_score", 0)
    
    # Sort by path score and return top candidates
    guards = guards.sort_values("path_score", ascending=False)
    return guards.head(10)


@st.cache_data(ttl=1800)  # Cache for 30 minutes
def display_top_suspects_compact(correlation_df: pd.DataFrame, consensus_df: pd.DataFrame, top_n: int = 10):
    """Display top suspects in a compact, technical format."""
    if correlation_df is None or len(correlation_df) == 0:
        return None
    
    # Aggregate by suspect
    agg_dict = {
        "correlation_score": "max",
        "time_alignment_score": "mean",
        "traffic_volume_similarity": "mean",
        "guard_overlap_probability": "mean",
        "path_likelihood_weight": "mean",
        "burst_similarity": "mean",
    }
    
    # Add PCAP features
    pcap_features = ["pcap_interarrival_similarity", "pcap_flow_duration_similarity", 
                     "pcap_packet_count_similarity", "pcap_directionality_similarity", 
                     "pcap_burst_density_similarity"]
    for feat in pcap_features:
        if feat in correlation_df.columns:
            agg_dict[feat] = "mean"
    
    # Add exit info
    if "exit_ip" in correlation_df.columns:
        agg_dict["exit_ip"] = "first"
    if "exit_port" in correlation_df.columns:
        agg_dict["exit_port"] = "first"
    
    ranking_df = (
        correlation_df.groupby("suspect_id")
        .agg(agg_dict)
        .reset_index()
        .sort_values("correlation_score", ascending=False)
        .head(top_n)
    )
    
    ranking_df["rank"] = range(1, len(ranking_df) + 1)
    return ranking_df, pcap_features


def display_ranked_suspects_visual(top_suspects: pd.DataFrame):
    """Display suspects as an attractive ranked leaderboard."""
    if top_suspects is None or len(top_suspects) == 0:
        return
    
    st.subheader("🏆 Ranked Suspect Leaderboard")
    
    # Limit to top 10 to reduce rendering load
    display_suspects = top_suspects.head(10)
    
    # Create visual leaderboard - use container to batch updates
    leaderboard_container = st.container()
    with leaderboard_container:
        # Build HTML in one go to reduce re-renders
        leaderboard_html = ""
        for idx, (_, row) in enumerate(display_suspects.iterrows()):
            rank = int(row['rank'])
            suspect_id = row['suspect_id']
            score = row['correlation_score']
            
            # Color based on rank
            if rank == 1:
                rank_color = "#FFD700"  # Gold
                rank_icon = "🥇"
                border_color = "#FFD700"
            elif rank == 2:
                rank_color = "#C0C0C0"  # Silver
                rank_icon = "🥈"
                border_color = "#C0C0C0"
            elif rank == 3:
                rank_color = "#CD7F32"  # Bronze
                rank_icon = "🥉"
                border_color = "#CD7F32"
            else:
                rank_color = "#1E88E5"
                rank_icon = f"#{rank}"
                border_color = "#3A3F4B"
            
            # Progress bar color based on score
            if score >= 0.8:
                progress_color = "#43A047"
            elif score >= 0.6:
                progress_color = "#FF6F00"
            else:
                progress_color = "#E53935"
            
            exit_ip = row.get('exit_ip', 'N/A')
            exit_port = row.get('exit_port', 'N/A')
            exit_addr = f"{exit_ip}:{exit_port}" if exit_ip != 'N/A' and exit_port != 'N/A' else exit_ip
            
            leaderboard_html += f"""
            <div style="background: linear-gradient(135deg, #262730 0%, #1E1E28 100%);
                        padding: 1.5rem; border-radius: 12px; border-left: 5px solid {border_color};
                        margin-bottom: 1rem; box-shadow: 0 4px 6px rgba(0, 0, 0, 0.3);
                        transition: transform 0.2s;">
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 1rem;">
                    <div style="display: flex; align-items: center; gap: 1rem;">
                        <div style="font-size: 2rem; font-weight: 800; color: {rank_color};">
                            {rank_icon}
                        </div>
                        <div>
                            <h3 style="color: #FAFAFA; margin: 0; font-size: 1.5rem;">{suspect_id}</h3>
                            <p style="color: #B0B0B0; margin: 0.25rem 0 0 0; font-size: 0.9rem;">
                                Exit: <span style="color: #43A047; font-family: monospace;">{exit_addr}</span>
                            </p>
                        </div>
                    </div>
                    <div style="text-align: right;">
                        <div style="font-size: 2.5rem; font-weight: 700; color: {rank_color}; margin: 0;">
                            {score:.3f}
                        </div>
                        <div style="color: #B0B0B0; font-size: 0.85rem;">Confidence Score</div>
                    </div>
                </div>
                <div style="background: #1E1E28; border-radius: 8px; padding: 0.5rem; margin-top: 1rem;">
                    <div style="background: {progress_color}; height: 8px; border-radius: 4px; width: {score * 100}%; transition: width 0.3s;"></div>
                </div>
                <div style="display: grid; grid-template-columns: repeat(4, 1fr); gap: 1rem; margin-top: 1rem;">
                    <div>
                        <div style="color: #B0B0B0; font-size: 0.75rem; text-transform: uppercase;">Time Align</div>
                        <div style="color: #FAFAFA; font-size: 1.1rem; font-weight: 600;">{row.get('time_alignment_score', 0):.3f}</div>
                    </div>
                    <div>
                        <div style="color: #B0B0B0; font-size: 0.75rem; text-transform: uppercase;">Traffic Sim</div>
                        <div style="color: #FAFAFA; font-size: 1.1rem; font-weight: 600;">{row.get('traffic_volume_similarity', 0):.3f}</div>
                    </div>
                    <div>
                        <div style="color: #B0B0B0; font-size: 0.75rem; text-transform: uppercase;">Guard Overlap</div>
                        <div style="color: #FAFAFA; font-size: 1.1rem; font-weight: 600;">{row.get('guard_overlap_probability', 0):.3f}</div>
                    </div>
                    <div>
                        <div style="color: #B0B0B0; font-size: 0.75rem; text-transform: uppercase;">Burst Sim</div>
                        <div style="color: #FAFAFA; font-size: 1.1rem; font-weight: 600;">{row.get('burst_similarity', 0):.3f}</div>
                    </div>
                </div>
            </div>
            """
        
        # Render all at once to reduce WebSocket updates
        st.markdown(leaderboard_html, unsafe_allow_html=True)


@st.cache_data(ttl=1800)  # Cache for 30 minutes
def create_correlation_heatmap(correlation_df: pd.DataFrame):
    """Create correlation heatmap of features."""
    if correlation_df is None or len(correlation_df) == 0:
        return None
    
    # Select numeric columns for correlation - limit to top features to reduce computation
    numeric_cols = correlation_df.select_dtypes(include=[np.number]).columns.tolist()
    # Remove suspect_id and other non-feature columns
    feature_cols = [col for col in numeric_cols if col not in ['rank']]
    
    # Limit to top 15 features to reduce computation time
    if len(feature_cols) > 15:
        # Select most important features (those with highest variance)
        variances = correlation_df[feature_cols].var().sort_values(ascending=False)
        feature_cols = variances.head(15).index.tolist()
    
    if len(feature_cols) < 2:
        return None
    
    corr_matrix = correlation_df[feature_cols].corr()
    
    fig = go.Figure(data=go.Heatmap(
        z=corr_matrix.values,
        x=corr_matrix.columns,
        y=corr_matrix.index,
        colorscale='RdYlBu_r',
        text=corr_matrix.values.round(2),
        texttemplate='%{text}',
        textfont={"size": 10},
        colorbar=dict(title="Correlation"),
    ))
    
    fig.update_layout(
        title=dict(
            text="Feature Correlation Heatmap",
            font=dict(size=18, color="#FAFAFA")
        ),
        width=800,
        height=600,
        paper_bgcolor="#0E1117",
        plot_bgcolor="#1E1E28",
        font=dict(color="#FAFAFA"),
    )
    
    return fig


@st.cache_data(ttl=1800)  # Cache for 30 minutes
def create_suspect_score_distribution(top_suspects: pd.DataFrame):
    """Create distribution chart of suspect scores."""
    if top_suspects is None or len(top_suspects) == 0:
        return None
    
    fig = go.Figure()
    
    fig.add_trace(go.Bar(
        x=top_suspects['suspect_id'],
        y=top_suspects['correlation_score'],
        marker=dict(
            color=top_suspects['correlation_score'],
            colorscale='RdYlGn',
            showscale=True,
            colorbar=dict(title="Score"),
            line=dict(width=2, color='white')
        ),
        text=[f"{s:.3f}" for s in top_suspects['correlation_score']],
        textposition="outside",
    ))
    
    fig.update_layout(
        title=dict(
            text="Suspect Confidence Score Distribution",
            font=dict(size=18, color="#FAFAFA")
        ),
        xaxis=dict(
            title=dict(text="Suspect ID", font=dict(color="#FAFAFA")),
            tickangle=-45,
            gridcolor="#3A3F4B",
            tickfont=dict(color="#B0B0B0"),
        ),
        yaxis=dict(
            title=dict(text="Confidence Score", font=dict(color="#FAFAFA")),
            gridcolor="#3A3F4B",
            tickfont=dict(color="#B0B0B0"),
        ),
        height=500,
        paper_bgcolor="#0E1117",
        plot_bgcolor="#1E1E28",
        font=dict(color="#FAFAFA"),
    )
    
    return fig


@st.cache_data(ttl=1800)  # Cache for 30 minutes
def create_feature_scatter_plot(correlation_df: pd.DataFrame, x_feat: str, y_feat: str):
    """Create scatter plot comparing two features."""
    if correlation_df is None or len(correlation_df) == 0:
        return None
    
    if x_feat not in correlation_df.columns or y_feat not in correlation_df.columns:
        return None
    
    # Sample data if too large to prevent performance issues
    plot_df = correlation_df.copy()
    if len(plot_df) > 1000:
        plot_df = plot_df.sample(n=1000, random_state=42)
    
    fig = px.scatter(
        plot_df,
        x=x_feat,
        y=y_feat,
        color='correlation_score',
        size='correlation_score',
        hover_data=['suspect_id'] if 'suspect_id' in plot_df.columns else [],
        color_continuous_scale='RdYlGn',
        title=f"{x_feat} vs {y_feat}",
    )
    
    fig.update_layout(
        paper_bgcolor="#0E1117",
        plot_bgcolor="#1E1E28",
        font=dict(color="#FAFAFA"),
        title_font_color="#FAFAFA",
    )
    
    return fig


def main():
    """Main dashboard application - Single scrollable page with advanced controls."""
    # Initialize session state for performance
    if "data_loaded" not in st.session_state:
        st.session_state.data_loaded = False
        st.session_state.data = None
    
    # Load data only once per session
    if not st.session_state.data_loaded or st.session_state.data is None:
        with st.spinner("🔄 Loading data..."):
            st.session_state.data = load_data()
            st.session_state.data_loaded = True
    
    data = st.session_state.data
    
    # Display executive summary at the top
    display_executive_summary(data)
    
    # Display disclaimer
    display_disclaimer()
    
    consensus_df = data.get("consensus")
    correlation_df = data.get("correlation")
    ml_metrics = data.get("ml_metrics")
    exit_events = data.get("exit_events")
    
    # ============================================
    # TOP CONTROL PANEL - All Filters Together
    # ============================================
    st.markdown("---")
    st.header("🎛️ Analysis Controls & Filters")
    
    control_col1, control_col2, control_col3, control_col4 = st.columns(4)
    
    with control_col1:
        st.subheader("📊 Network Filters")
        if consensus_df is not None:
            total_nodes = len(consensus_df)
            guard_count = len(consensus_df[consensus_df.get("is_guard", False) == True]) if "is_guard" in consensus_df.columns else 0
            exit_count = len(consensus_df[consensus_df.get("is_exit", False) == True]) if "is_exit" in consensus_df.columns else 0
            st.metric("Total Nodes", f"{total_nodes:,}")
            st.metric("Guard Nodes", f"{guard_count:,}")
            st.metric("Exit Nodes", f"{exit_count:,}")
        else:
            st.warning("No consensus data")
    
    with control_col2:
        st.subheader("🔗 Correlation Filters")
        if correlation_df is not None:
            min_corr = st.slider("Min Correlation", 0.0, 1.0, 0.0, 0.05, key="min_corr")
            time_window = st.slider("Time Window (min)", 1, 120, 30, 5, key="time_window")
            top_n_suspects = st.slider("Top N Suspects", 5, 50, 10, 5, key="top_n")
            st.metric("Total Correlations", len(correlation_df))
            st.metric("Avg Score", f"{correlation_df['correlation_score'].mean():.3f}")
        else:
            st.warning("No correlation data")
            min_corr = 0.0
            time_window = 30
            top_n_suspects = 10
    
    with control_col3:
        st.subheader("📈 ML Model Status")
        if ml_metrics:
            st.metric("ROC-AUC", f"{ml_metrics.get('roc_auc', 0):.3f}")
            st.metric("Precision", f"{ml_metrics.get('precision', 0):.3f}")
            st.metric("Recall", f"{ml_metrics.get('recall', 0):.3f}")
            if data.get("ml_model_type") == "Enhanced":
                st.success("✅ Enhanced Model")
            else:
                st.info("📊 Baseline Model")
        else:
            st.warning("No ML metrics")
    
    with control_col4:
        st.subheader("📄 Export Reports")
        # Export buttons always visible
        export_col1, export_col2 = st.columns(2)
        
        def export_csv_full(data_dict):
            """Export comprehensive CSV report with top 10 suspects."""
            if correlation_df is None or len(correlation_df) == 0:
                return None
            
            # Get top 10 suspects
            result = display_top_suspects_compact(correlation_df, consensus_df, 10)
            if result:
                top_suspects, _ = result
            else:
                top_suspects = None
            
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            csv_path = f"forensic_report_{timestamp}.csv"
            
            # Create comprehensive report
            report_data = []
            
            # Add summary section
            report_data.append({
                "Section": "SUMMARY",
                "Metric": "Total Correlations",
                "Value": str(len(correlation_df)),
                "Details": f"Average Score: {correlation_df['correlation_score'].mean():.3f}"
            })
            report_data.append({
                "Section": "SUMMARY",
                "Metric": "Max Correlation",
                "Value": f"{correlation_df['correlation_score'].max():.3f}",
                "Details": ""
            })
            
            # Add top 10 suspects
            if top_suspects is not None and len(top_suspects) > 0:
                for _, row in top_suspects.iterrows():
                    report_data.append({
                        "Section": "TOP_SUSPECT",
                        "Metric": f"Rank #{int(row['rank'])}",
                        "Value": row['suspect_id'],
                        "Details": f"Score: {row['correlation_score']:.3f} | Exit: {row.get('exit_ip', 'N/A')}:{row.get('exit_port', 'N/A')} | Time Align: {row.get('time_alignment_score', 0):.3f} | Traffic Sim: {row.get('traffic_volume_similarity', 0):.3f} | Guard Overlap: {row.get('guard_overlap_probability', 0):.3f}"
                    })
            
            # Add all correlation data
            report_df = pd.DataFrame(report_data)
            report_df.to_csv(csv_path, index=False)
            
            # Also save full correlation data
            full_csv_path = f"forensic_report_full_{timestamp}.csv"
            correlation_df.to_csv(full_csv_path, index=False)
            
            return csv_path
        
        def export_pdf_full(data_dict):
            """Export comprehensive PDF report with top 10 suspects."""
            try:
                timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
                pdf_path = f"forensic_report_{timestamp}.pdf"
                doc = SimpleDocTemplate(pdf_path, pagesize=letter)
                story = []
                
                styles = getSampleStyleSheet()
                title_style = ParagraphStyle(
                    "CustomTitle", parent=styles["Heading1"],
                    fontSize=18, textColor=colors.HexColor("#1f77b4"), spaceAfter=30
                )
                
                story.append(Paragraph("TOR Metadata Correlation Forensic Report", title_style))
                story.append(Paragraph(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", styles["Normal"]))
                story.append(Spacer(1, 0.2 * inch))
                
                disclaimer_style = ParagraphStyle(
                    "Disclaimer", parent=styles["Normal"],
                    fontSize=10, textColor=colors.HexColor("#d32f2f"),
                    backColor=colors.HexColor("#fff3cd"), borderPadding=10
                )
                story.append(Paragraph(
                    "<b>IMPORTANT DISCLAIMER:</b><br/>"
                    "Correlation increases confidence; it does not prove identity.<br/>"
                    "ML output is probabilistic. Final attribution requires human investigation.",
                    disclaimer_style
                ))
                story.append(Spacer(1, 0.3 * inch))
                
                if correlation_df is not None:
                    corr_df = correlation_df
                    story.append(Paragraph("Summary Statistics", styles["Heading2"]))
                    summary_data = [
                        ["Metric", "Value"],
                        ["Total Correlations", str(len(corr_df))],
                        ["Avg Correlation", f"{corr_df['correlation_score'].mean():.3f}"],
                        ["Max Correlation", f"{corr_df['correlation_score'].max():.3f}"],
                        ["Min Correlation", f"{corr_df['correlation_score'].min():.3f}"],
                    ]
                    summary_table = Table(summary_data, colWidths=[2 * inch, 4 * inch])
                    summary_table.setStyle(TableStyle([
                        ("BACKGROUND", (0, 0), (-1, 0), colors.grey),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                        ("ALIGN", (0, 0), (-1, -1), "LEFT"),
                        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                        ("GRID", (0, 0), (-1, -1), 1, colors.black),
                    ]))
                    story.append(summary_table)
                    story.append(Spacer(1, 0.3 * inch))
                    
                    # Get top 10 suspects
                    result = display_top_suspects_compact(corr_df, consensus_df, 10)
                    if result:
                        top_suspects, _ = result
                        
                        story.append(Paragraph("Top 10 Suspected Identities", styles["Heading2"]))
                        story.append(Spacer(1, 0.2 * inch))
                        
                        # Create table for top suspects
                        suspect_headers = ["Rank", "Suspect ID", "Confidence", "Exit IP:Port", "Time Align", "Traffic Sim", "Guard Overlap"]
                        suspect_data = [suspect_headers]
                        
                        for _, row in top_suspects.iterrows():
                            exit_ip = row.get('exit_ip', 'N/A')
                            exit_port = row.get('exit_port', 'N/A')
                            exit_addr = f"{exit_ip}:{exit_port}" if exit_ip != 'N/A' and exit_port != 'N/A' else exit_ip
                            
                            suspect_data.append([
                                str(int(row['rank'])),
                                row['suspect_id'],
                                f"{row['correlation_score']:.3f}",
                                exit_addr,
                                f"{row.get('time_alignment_score', 0):.3f}",
                                f"{row.get('traffic_volume_similarity', 0):.3f}",
                                f"{row.get('guard_overlap_probability', 0):.3f}",
                            ])
                        
                        suspect_table = Table(suspect_data, colWidths=[0.5*inch, 1.5*inch, 0.8*inch, 1.2*inch, 0.8*inch, 0.8*inch, 0.8*inch])
                        suspect_table.setStyle(TableStyle([
                            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f77b4")),
                            ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                            ("ALIGN", (0, 0), (-1, -1), "LEFT"),
                            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                            ("FONTSIZE", (0, 0), (-1, 0), 10),
                            ("FONTSIZE", (0, 1), (-1, -1), 8),
                            ("GRID", (0, 0), (-1, -1), 1, colors.black),
                            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f0f0f0")]),
                        ]))
                        story.append(suspect_table)
                
                doc.build(story)
                return pdf_path
            except Exception as e:
                st.error(f"PDF Error: {e}")
                return None
        
        # Store export state in session state
        if "csv_ready" not in st.session_state:
            st.session_state.csv_ready = False
        if "pdf_ready" not in st.session_state:
            st.session_state.pdf_ready = False
        
        with export_col1:
            csv_clicked = st.button("📥 CSV", type="primary", key="export_csv_btn")
            if csv_clicked:
                csv_path = export_csv_full(data)
                if csv_path and Path(csv_path).exists():
                    st.session_state.csv_path = csv_path
                    st.session_state.csv_ready = True
            
            if st.session_state.get("csv_ready", False):
                csv_path = st.session_state.get("csv_path")
                if csv_path and Path(csv_path).exists():
                    with open(csv_path, "rb") as f:
                        st.download_button(
                            "⬇️ Download CSV",
                            f.read(),
                            file_name=csv_path,
                            mime="text/csv",
                            width='stretch',
                            key="dl_csv"
                        )
        
        with export_col2:
            pdf_clicked = st.button("📄 PDF", type="primary", key="export_pdf_btn")
            if pdf_clicked:
                pdf_path = export_pdf_full(data)
                if pdf_path and Path(pdf_path).exists():
                    st.session_state.pdf_path = pdf_path
                    st.session_state.pdf_ready = True
            
            if st.session_state.get("pdf_ready", False):
                pdf_path = st.session_state.get("pdf_path")
                if pdf_path and Path(pdf_path).exists():
                    with open(pdf_path, "rb") as f:
                        st.download_button(
                            "⬇️ Download PDF",
                            f.read(),
                            file_name=pdf_path,
                            mime="application/pdf",
                            width='stretch',
                            key="dl_pdf"
                        )
    
    # ============================================
    # TOP 10 SUSPECTS - Prominent Display
    # ============================================
    st.markdown("---")
    st.header("🎯 Top 10 Suspected Identities")
    
    if correlation_df is not None and len(correlation_df) > 0:
        result = display_top_suspects_compact(correlation_df, consensus_df, top_n_suspects)
        if result is None:
            top_suspects = None
            pcap_features = []
        else:
            top_suspects, pcap_features = result
        
        if top_suspects is not None and len(top_suspects) > 0:
            # Display ranked leaderboard
            display_ranked_suspects_visual(top_suspects)
            
            # Add visualizations - use expander to reduce initial load
            st.markdown("---")
            with st.expander("📊 Suspect Score Visualizations", expanded=False):
                try:
                    col1, col2 = st.columns(2)
                    
                    with col1:
                        score_dist_fig = create_suspect_score_distribution(top_suspects)
                        if score_dist_fig:
                            st.plotly_chart(score_dist_fig, width='stretch')
                    
                    with col2:
                        # Feature comparison scatter plot
                        if len(top_suspects) > 0 and 'time_alignment_score' in top_suspects.columns and 'traffic_volume_similarity' in top_suspects.columns:
                            scatter_fig = create_feature_scatter_plot(
                                top_suspects,
                                'time_alignment_score',
                                'traffic_volume_similarity'
                            )
                            if scatter_fig:
                                st.plotly_chart(scatter_fig, width='stretch')
                except Exception as e:
                    st.error(f"Error creating visualizations: {str(e)}")
            
            # Detailed table
            st.subheader("📊 Detailed Suspect Analysis")
            display_cols = ["rank", "suspect_id", "correlation_score", "time_alignment_score",
                          "traffic_volume_similarity", "guard_overlap_probability"]
            if "exit_ip" in top_suspects.columns:
                display_cols.append("exit_ip")
            if "exit_port" in top_suspects.columns:
                display_cols.append("exit_port")
            
            # Add PCAP features if available
            for feat in pcap_features:
                if feat in top_suspects.columns:
                    display_cols.append(feat)
            
            display_cols = [col for col in display_cols if col in top_suspects.columns]
            st.dataframe(top_suspects[display_cols], width='stretch', hide_index=True, height=400)
            
            # Exit-to-Guard Analysis for Top Suspect
            if len(top_suspects) > 0:
                top_suspect = top_suspects.iloc[0]
                exit_ip = top_suspect.get("exit_ip", None)
                
                if exit_ip and pd.notna(exit_ip) and exit_ip != "":
                    st.markdown("---")
                    st.subheader(f"🔍 Exit-to-Guard Path Analysis: {exit_ip}")
                    st.markdown(f"""
                    <div class="info-box">
                    <strong>Analysis:</strong> If <span class='ip-address'>{exit_ip}</span> was used for the attack,
                    these are the highest probability guard nodes that could have been part of the TOR circuit.
                    </div>
                    """, unsafe_allow_html=True)
                    
                    guard_candidates = analyze_exit_to_guard_paths(str(exit_ip), consensus_df, correlation_df)
                    
                    if len(guard_candidates) > 0:
                        guard_display = guard_candidates[["nickname", "ip_address", "orport", "bandwidth", 
                                                         "stability_score", "path_score"]].copy()
                        guard_display.columns = ["Nickname", "IP Address", "Port", "Bandwidth", "Stability", "Path Score"]
                        guard_display["IP:Port"] = guard_display.apply(
                            lambda r: f"{r['IP Address']}:{r['Port']}" if pd.notna(r['IP Address']) else "N/A",
                            axis=1
                        )
                        st.dataframe(guard_display[["Nickname", "IP:Port", "Bandwidth", "Stability", "Path Score"]],
                                   width='stretch', hide_index=True, height=300)
                    else:
                        st.info("No guard node candidates found.")
        else:
            st.warning("No suspects found matching criteria.")
    else:
        st.warning("No correlation data available. Please run the correlation pipeline first.")
    
    # ============================================
    # TOR Topology Visualization - 3D Network Map (PROMINENT)
    # ============================================
    st.markdown("---")
    st.header("🌐 TOR Network Topology - 3D Interactive Visualization")
    st.markdown("""
    <div class="info-box">
    <strong>Interactive 3D Network Map:</strong> Visualize Guard → Middle → Exit node connections.
    Hover over nodes to see IP addresses and ports. Rotate and zoom to explore the network topology.
    </div>
    """, unsafe_allow_html=True)
    try:
        visualize_tor_topology_enhanced(consensus_df, correlation_df)
    except Exception as e:
        st.error(f"Error rendering topology: {str(e)}")
        st.info("Try reducing the node sample size or adjusting filters.")
    
    # ============================================
    # Correlation Heatmap & Feature Analysis
    # ============================================
    if correlation_df is not None and len(correlation_df) > 0:
        st.markdown("---")
        st.header("📈 Advanced Feature Analysis")
        
        # Use expander to reduce initial rendering
        with st.expander("🔗 Feature Correlation Heatmap", expanded=False):
            try:
                heatmap_fig = create_correlation_heatmap(correlation_df)
                if heatmap_fig:
                    st.plotly_chart(heatmap_fig, width='stretch')
            except Exception as e:
                st.error(f"Error creating heatmap: {str(e)}")
        
        # Feature scatter plots - use expander
        with st.expander("📊 Feature Comparison Scatter Plots", expanded=False):
            try:
                scatter_col1, scatter_col2 = st.columns(2)
                
                # Get numeric columns once
                numeric_cols = [col for col in correlation_df.columns 
                              if correlation_df[col].dtype in ['float64', 'int64'] 
                              and col not in ['rank']]
                
                with scatter_col1:
                    feat_x = st.selectbox("X-Axis Feature", numeric_cols, key="scatter_x")
                with scatter_col2:
                    feat_y = st.selectbox("Y-Axis Feature", numeric_cols, key="scatter_y")
                
                if feat_x and feat_y and feat_x != feat_y:
                    scatter_fig = create_feature_scatter_plot(correlation_df, feat_x, feat_y)
                    if scatter_fig:
                        st.plotly_chart(scatter_fig, width='stretch')
            except Exception as e:
                st.error(f"Error creating scatter plot: {str(e)}")
    
    # ============================================
    # PCAP Data Analysis
    # ============================================
    if correlation_df is not None and len(correlation_df) > 0:
        pcap_cols = [col for col in correlation_df.columns if "pcap" in col.lower()]
        if len(pcap_cols) > 0:
            st.markdown("---")
            st.header("📡 PCAP Traffic Analysis")
            
            pcap_col1, pcap_col2 = st.columns(2)
            
            with pcap_col1:
                st.subheader("PCAP Feature Statistics")
                pcap_stats = {}
                for col in pcap_cols:
                    if col in correlation_df.columns:
                        pcap_stats[col.replace("pcap_", "").replace("_", " ").title()] = {
                            "Mean": correlation_df[col].mean(),
                            "Max": correlation_df[col].max(),
                            "Min": correlation_df[col].min()
                        }
                
                for feat_name, stats in pcap_stats.items():
                    st.metric(feat_name, f"{stats['Mean']:.3f}", 
                            delta=f"Range: {stats['Min']:.3f} - {stats['Max']:.3f}")
            
            with pcap_col2:
                st.subheader("PCAP Feature Distribution")
                if len(pcap_cols) > 0:
                    selected_pcap = st.selectbox("Select Feature", pcap_cols, key="pcap_feat")
                    if selected_pcap in correlation_df.columns:
                        fig = px.histogram(
                            correlation_df, x=selected_pcap,
                            nbins=30, title=f"Distribution: {selected_pcap}",
                            color_discrete_sequence=["#1E88E5"]
                        )
                        fig.update_layout(
                            paper_bgcolor="#0E1117",
                            plot_bgcolor="#1E1E28",
                            font_color="#FAFAFA",
                            title_font_color="#FAFAFA"
                        )
                        st.plotly_chart(fig, width='stretch')
            
            # PCAP feature box plots - use expander
            with st.expander("📦 PCAP Feature Box Plots", expanded=False):
                try:
                    selected_pcap_box = st.selectbox("Select PCAP Feature for Box Plot", pcap_cols, key="pcap_box")
                    if selected_pcap_box in correlation_df.columns:
                        # Sample data if too large
                        plot_df = correlation_df.copy()
                        if len(plot_df) > 500:
                            plot_df = plot_df.sample(n=500, random_state=42)
                        
                        box_fig = px.box(
                            plot_df,
                            y=selected_pcap_box,
                            title=f"Box Plot: {selected_pcap_box}",
                            color_discrete_sequence=["#FF6F00"]
                        )
                        box_fig.update_layout(
                            paper_bgcolor="#0E1117",
                            plot_bgcolor="#1E1E28",
                            font_color="#FAFAFA",
                            title_font_color="#FAFAFA"
                        )
                        st.plotly_chart(box_fig, width='stretch')
                except Exception as e:
                    st.error(f"Error creating box plot: {str(e)}")
    
    # ============================================
    # Timeline Reconstruction - In Expander for Performance
    # ============================================
    st.markdown("---")
    with st.expander("⏱️ Timeline Reconstruction", expanded=False):
        try:
            visualize_timeline_enhanced(correlation_df, exit_events)
        except Exception as e:
            st.error(f"Error rendering timeline: {str(e)}")
    
    # ============================================
    # Feature Contribution Analysis - In Expander
    # ============================================
    st.markdown("---")
    with st.expander("📈 Feature Contribution Analysis", expanded=False):
        try:
            visualize_feature_contribution_enhanced(data.get("feature_importance"))
        except Exception as e:
            st.error(f"Error rendering feature contribution: {str(e)}")
    
    # ============================================
    # Node Details - In Expander
    # ============================================
    st.markdown("---")
    with st.expander("🔍 Node Details & IP Addresses", expanded=False):
        try:
            display_node_details(consensus_df)
        except Exception as e:
            st.error(f"Error rendering node details: {str(e)}")
    
    # Footer disclaimer
    st.markdown("---")
    st.markdown(
        """
        <div class="warning-box" style="margin-top: 2rem;">
        <strong>⚠️ IMPORTANT REMINDER:</strong><br>
        Correlation ≠ Identification<br>
        ML output is probabilistic.<br>
        Final attribution requires human investigation.<br>
        This tool assists investigators, not replaces them.
        </div>
        """,
        unsafe_allow_html=True,
    )


if __name__ == "__main__":
    main()


import streamlit as st
import plotly.express as px
from server import parse_logs, create_features, detect_anomalies


# ---------------- PAGE CONFIG ----------------

st.set_page_config(
    page_title="SentinelAI - Log Anomaly Detection",
    page_icon="🛡️",
    layout="wide"
)


# ---------------- CUSTOM CSS ----------------

st.markdown(
    """
    <style>

    /* Main Background */

    .main {
        background-color: #0f172a;
    }


    /* Title */

    h1 {
        color: #38bdf8;
        text-align:center;
        font-size:42px;
    }


    h2,h3 {
        color:#e2e8f0;
    }


    /* Metric Cards */

    div[data-testid="metric-container"] {

        background-color:#1e293b;
        border-radius:15px;
        padding:20px;
        border:1px solid #334155;

    }


    div[data-testid="metric-container"] label {

        color:#94a3b8;

    }


    div[data-testid="metric-container"] div {

        color:#38bdf8;

    }


    /* Dataframe */

    .stDataFrame {

        border-radius:10px;

    }


    /* Sidebar */

    section[data-testid="stSidebar"] {

        background-color:#020617;

    }


    </style>
    """,
    unsafe_allow_html=True
)



# ---------------- SIDEBAR ----------------


st.sidebar.title("🛡️ SentinelAI")


st.sidebar.markdown(
"""
### Server Security Analytics

This dashboard uses:

🤖 Machine Learning

Algorithm:
**Isolation Forest**

Purpose:
Detect abnormal IP behaviour
from server logs.
"""
)


st.sidebar.divider()


st.sidebar.info(
"""
Built using:

🐍 Python  
📊 Pandas  
🧠 Scikit-learn  
🚀 Streamlit
"""
)



# ---------------- HEADER ----------------


st.markdown(
"""
<h1>
🛡️ SentinelAI
</h1>

<p style="
text-align:center;
color:#94a3b8;
font-size:20px;
">

AI-Powered Server Log Anomaly Detection Dashboard

</p>

""",
unsafe_allow_html=True
)



# ---------------- FILE UPLOAD ----------------


uploaded_file = st.file_uploader(
    "📂 Upload Server Log File",
    type=["log","txt"]
)



# ---------------- MAIN LOGIC ----------------


if uploaded_file:


    df = parse_logs(uploaded_file)

    features = create_features(df)

    result = detect_anomalies(features)



    anomalies = result[
        result["Prediction"]=="Anomaly"
    ]



    # ---------------- KPI SECTION ----------------


    st.subheader("📊 Security Overview")


    col1,col2,col3,col4 = st.columns(4)



    with col1:

        st.metric(
            "Total Requests",
            len(df)
        )


    with col2:

        st.metric(
            "Unique IPs",
            result["IP Address"].nunique()
        )


    with col3:

        st.metric(
            "Suspicious IPs",
            len(anomalies)
        )


    with col4:

        rate = round(
            (len(anomalies)/len(result))*100,
            2
        )

        st.metric(
            "Threat Rate",
            f"{rate}%"
        )



    st.divider()



    # ---------------- TABS ----------------


    tab1,tab2,tab3,tab4 = st.tabs(
    [
    "📊 Analytics",
    "📄 Raw Logs",
    "📈 IP Behaviour",
    "🚨 Threat Detection"
    ]
    )

    with tab1:

    st.subheader("📊 Traffic Analytics")


    col1,col2 = st.columns(2)



    # ---------------- TOP IPS ----------------


    with col1:

        st.markdown(
            "### 🌐 Top 10 IP Addresses"
        )


        top_ips = (
            df["IP Address"]
            .value_counts()
            .head(10)
            .reset_index()
        )


        top_ips.columns = [
            "IP Address",
            "Requests"
        ]


        fig = px.bar(
            top_ips,
            x="IP Address",
            y="Requests",
            title="Most Active IPs"
        )


        st.plotly_chart(
            fig,
            use_container_width=True
        )



    # ---------------- STATUS CODES ----------------


    with col2:

        st.markdown(
            "### 🚦 HTTP Status Distribution"
        )


        status = (
            df["Status Code"]
            .value_counts()
            .reset_index()
        )


        status.columns=[
            "Status Code",
            "Count"
        ]


        fig = px.pie(
            status,
            names="Status Code",
            values="Count",
            title="HTTP Response Codes"
        )


        st.plotly_chart(
            fig,
            use_container_width=True
        )



    st.divider()



    # ---------------- ENDPOINT ANALYSIS ----------------



    st.markdown(
        "### 📌 Most Accessed Endpoints"
    )


    endpoints = (
        df["Endpoint"]
        .value_counts()
        .head(10)
        .reset_index()
    )


    endpoints.columns=[
        "Endpoint",
        "Requests"
    ]



    fig = px.bar(
        endpoints,
        x="Endpoint",
        y="Requests",
        title="Popular Endpoints"
    )


    st.plotly_chart(
        fig,
        use_container_width=True
    )



    st.divider()



    # ---------------- ANOMALY DISTRIBUTION ----------------



    st.markdown(
        "### 🤖 Machine Learning Results"
    )


    prediction = (
        result["Prediction"]
        .value_counts()
        .reset_index()
    )


    prediction.columns=[
        "Type",
        "Count"
    ]



    fig = px.pie(
        prediction,
        names="Type",
        values="Count",
        title="Normal vs Anomalous IPs"
    )


    st.plotly_chart(
        fig,
        use_container_width=True
    )

    with tab2:

        st.subheader(
            "Parsed Server Logs"
        )

        st.dataframe(
            df,
            use_container_width=True
        )



    with tab3:

        st.subheader(
            "IP Behaviour Features"
        )

        st.dataframe(
            result,
            use_container_width=True
        )



    with tab4:

        st.subheader(
            "Detected Anomalies"
        )


        if len(anomalies)>0:

            st.error(
                f"🚨 {len(anomalies)} suspicious IPs detected"
            )


            st.dataframe(
                anomalies,
                use_container_width=True
            )


        else:

            st.success(
                "✅ No suspicious activity detected"
            )


else:

    st.warning(
        "Upload a server log file to start analysis."
    )
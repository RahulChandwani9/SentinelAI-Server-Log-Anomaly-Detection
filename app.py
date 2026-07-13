import streamlit as st
from server import parse_logs, create_features, detect_anomalies

# ---------------- PAGE CONFIG ----------------
st.set_page_config(
    page_title="Server Log Anomaly Detector",
    page_icon="🔐",
    layout="wide"
)
# ---------------- CUSTOM CSS ----------------
st.markdown(
    """
    <style>

    .main {
        background-color: #f7f9fc;
    }

    h1 {
        color: #1f4e79;
    }

    </style>
    """,
    unsafe_allow_html=True
)

# ---------------- SIDEBAR ----------------

st.sidebar.title("🔐 Security Dashboard")

st.sidebar.info(
    """
    This application analyzes server logs
    and detects suspicious IP addresses
    using Machine Learning.

    Model:
    Isolation Forest
    """
)
# ---------------- TITLE ----------------
st.title("🔐 Server Log Anomaly Detection System")

st.markdown(
    """
    Upload your server log file to extract user behaviour,
    generate features, and detect anomalous IP activity.
    """
)


# ---------------- FILE UPLOAD ----------------

uploaded_file = st.file_uploader(
    "📂 Upload your server log file",
    type=["log", "txt"]
)



if uploaded_file:
    # Parse Logs
    df = parse_logs(uploaded_file)

    # Create Features
    features = create_features(df)

    # Detect Anomalies
    X = detect_anomalies(features)

    # ---------------- SUMMARY ----------------
    st.subheader("📊 Detection Summary")

    col1, col2 = st.columns(2)

    anomalies = X[X["Prediction"] == "Anomaly"]

    with col1:
        st.metric(
            "Total IP Addresses",
            len(X)
        )

    with col2:
        st.metric(
            "Suspicious IPs",
            len(anomalies)
        )
    # ---------------- TABS ----------------
    tab1, tab2, tab3 = st.tabs(
        [
            "📄 Parsed Logs",
            "⚙️ IP Behaviour Features",
            "🚨 Detection Results"
        ]
    )
    # ---------------- TAB 1 ----------------

    with tab1:
        st.subheader("Parsed Server Logs")

        st.dataframe(
            df,
            use_container_width=True
        )
    # ---------------- TAB 2 ----------------

    with tab2:
        st.subheader("IP Behavioural Features")

        st.dataframe(
            features,
            use_container_width=True
        )
    # ---------------- TAB 3 ----------------

    with tab3:
        st.subheader("Anomaly Detection Results")

        def highlight_anomaly(row):

            if row["Prediction"] == "Anomaly":
                return ["background-color: #ffcccc"] * len(row)

            return [""] * len(row)

        st.dataframe(
            X.style.apply(
                highlight_anomaly,
                axis=1
            ),
            use_container_width=True
        )
        st.subheader("🚨 Suspicious IP Addresses")

        if len(anomalies) > 0:

            st.dataframe(
                anomalies,
                use_container_width=True
            )
        else:

            st.success(
                "No suspicious IP addresses detected."
            )

        # ---------------- DOWNLOAD REPORT ----------------
        csv = X.to_csv(index=False)

        st.download_button(
            label="⬇️ Download Anomaly Report",
            data=csv,
            file_name="anomaly_report.csv",
            mime="text/csv"
        )
else:
    st.warning(
        "Please upload a log file to start analysis."
    )
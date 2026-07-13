import re
import pandas as pd
from sklearn.ensemble import IsolationForest
pattern = r'^(\d+\.\d+\.\d+\.\d+) - - \[(.*?)\] "([A-Za-z]+) (\S+) HTTP/1.1" (\d+) (\d+)'

def parse_logs(file):
    logs = []
    for line in file:
        line = line.decode("utf-8").strip()
        match = re.search(pattern, line)

        if match:
            record = {
                "IP Address": match.group(1),
                "Timestamp": match.group(2),
                "HTTP Method": match.group(3),
                "Endpoint": match.group(4),
                "Status Code": match.group(5),
                "Response Size": match.group(6)
            }
            logs.append(record)

    df = pd.DataFrame(logs)
    df["Status Code"] = df["Status Code"].astype(int)
    df["Response Size"] = df["Response Size"].astype(int)

    return df

def create_features(df):
    total = df.groupby("IP Address").size().reset_index(name="Total Requests")
    avg_size=df.groupby("IP Address")["Response Size"].mean().reset_index(name="Average Response Size");
    failed=df[df["Status Code"]==401].groupby("IP Address").size().reset_index(name="Failed Requests");
    endpoints = df.groupby("IP Address")["Endpoint"].nunique().reset_index(name="Unique Endpoints")

    features=total.merge(avg_size,on="IP Address")
    features=features.merge(failed,on="IP Address",how="left") 
    #kyuki agar left nahi daala toh woh dusri IPS jaise !92 yeh sab hai woh gayab hojayegi kyuki
    #failed sirf 10.... wale ka hi hua h
    features=features.merge(endpoints,on="IP Address")
    features.fillna(0, inplace=True)
    return features

def detect_anomalies(features):
    print(features.columns)
    model=IsolationForest(contamination=0.2,random_state=42)
    ml_data = features[[
        "Total Requests",
        "Average Response Size",
        "Failed Requests",
        "Unique Endpoints"
    ]]
    model.fit(ml_data)
    predictions = model.predict(ml_data)
    features["Prediction"] = predictions
    features["Prediction"]=features["Prediction"].astype(str)
    features["Prediction"]=features["Prediction"].replace(to_replace="1",value="Normal")
    features["Prediction"]=features["Prediction"].replace(to_replace="-1",value="Anomaly")
 
    return features
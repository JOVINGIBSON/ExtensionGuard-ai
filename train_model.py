"""Train a real classifier from a labelled CSV. No model is fabricated at runtime."""
import argparse, json
from pathlib import Path
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score, precision_score, recall_score, f1_score
import joblib

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--data",default="dataset/extensions_features.csv")
    args=p.parse_args()
    df=pd.read_csv(args.data)
    if "label" not in df: raise SystemExit("CSV must include a label column (0=benign, 1=malicious).")
    y=df.pop("label")
    if set(y.unique())-{0,1}: raise SystemExit("Labels must be 0 (benign) or 1 (malicious).")
    X=df.select_dtypes(include=["number"]).fillna(0)
    if len(df)<20 or y.nunique()<2: raise SystemExit("Need >=20 labelled samples and both classes; more data is strongly recommended.")
    X_train,X_test,y_train,y_test=train_test_split(X,y,test_size=.25,random_state=42,stratify=y)
    model=RandomForestClassifier(n_estimators=300,class_weight="balanced",random_state=42,min_samples_leaf=2)
    model.fit(X_train,y_train)
    pred=model.predict(X_test)
    print("Accuracy:",accuracy_score(y_test,pred))
    print("Precision:",precision_score(y_test,pred,zero_division=0))
    print("Recall:",recall_score(y_test,pred,zero_division=0))
    print("F1:",f1_score(y_test,pred,zero_division=0))
    print("Confusion matrix:\\n",confusion_matrix(y_test,pred))
    print(classification_report(y_test,pred,zero_division=0))
    out=Path("models"); out.mkdir(exist_ok=True)
    joblib.dump(model,out/"extension_model.joblib")
    (out/"feature_columns.json").write_text(json.dumps(list(X.columns),indent=2))
    (out/"evaluation.json").write_text(json.dumps({"accuracy":accuracy_score(y_test,pred),"precision":precision_score(y_test,pred,zero_division=0),"recall":recall_score(y_test,pred,zero_division=0),"f1":f1_score(y_test,pred,zero_division=0),"confusion_matrix":confusion_matrix(y_test,pred).tolist()},indent=2))
    print("Saved model and evaluation to models/.")
if __name__=="__main__": main()

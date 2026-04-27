import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier, StackingClassifier
from sklearn.svm import SVC
from sklearn.linear_model import LogisticRegression

from sklearn.metrics import accuracy_score, classification_report

# ============================
# LOAD DATASET
# ============================

data = pd.read_csv("phishing.csv")

selected_features = [
    "URL_Length",
    "having_At_Symbol",
    "double_slash_redirecting",
    "Prefix_Suffix",
    "having_Sub_Domain",
    "SSLfinal_State",
    "URL_of_Anchor",
    "Links_in_tags"
]

X = data[selected_features]
y = data["Result"]

# Convert label
# -1 → 0

y = y.replace(-1, 0)

# ============================
# TRAIN TEST SPLIT
# ============================

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42,
    stratify=y
)

# ============================
# BASE MODELS
# ============================

base_models = [
    (
        "dt",
        DecisionTreeClassifier(
            max_depth=10,
            random_state=42
        )
    ),

    (
        "rf",
        RandomForestClassifier(
            n_estimators=200,
            random_state=42
        )
    ),

    (
        "svm",
        SVC(
            probability=True,
            kernel="rbf",
            random_state=42
        )
    )
]

# ============================
# META MODEL
# ============================

meta_model = LogisticRegression()

# ============================
# STACKING CLASSIFIER
# ============================

stack_model = StackingClassifier(
    estimators=base_models,
    final_estimator=meta_model,
    passthrough=False
)

# ============================
# TRAIN MODEL
# ============================

stack_model.fit(X_train, y_train)

# ============================
# PREDICTION
# ============================

pred = stack_model.predict(X_test)

print("\n===== ENSEMBLE STACKING RESULT =====")

print("Accuracy:", accuracy_score(y_test, pred))
print(classification_report(y_test, pred))

# ============================
# SAVE MODEL
# ============================

joblib.dump(
    stack_model,
    "stacking_model.pkl"
)

print("\nStacking model saved successfully!")
"""
Train XGBoost to flag attacking IP addresses, and compare four set-ups.

Labels come from a Fail2ban-style rule, not from people: an IP address is an attack
if it has 3 or more failed logins inside one 10-minute window.

    python -m ml.train data/sample
"""

import argparse

import numpy as np
import pandas as pd
import xgboost as xgb
from sklearn.metrics import accuracy_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

from ml.load import extract_features, read_logins

# The label is computed from failed logins, so these features nearly give it away.
OUTCOME_FEATURES = ['failed_login_count', 'successful_login_count',
                    'login_success_rate', 'failed_login_rate']


def fail2ban_ips(logins: pd.DataFrame, max_failures: int = 3, window: str = '10min') -> set:
    """IP addresses with at least max_failures failed logins in one window."""
    failed = logins[logins['success'] == 0]
    counts = failed.groupby(['ip_address', failed['timestamp'].dt.floor(window)]).size()
    return set(counts[counts >= max_failures].index.get_level_values('ip_address'))


def evaluate(df: pd.DataFrame, weighted: bool, use_outcome: bool) -> dict:
    drop = ['ip_address', 'label'] + ([] if use_outcome else OUTCOME_FEATURES)
    X = df.drop(columns=drop).fillna(0).to_numpy(dtype=np.float32)
    y = df['label'].to_numpy()

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y)
    scaler = StandardScaler().fit(X_train)

    # Weight each attack by how much rarer attacks are than normal addresses.
    weight = (y_train == 0).sum() / (y_train == 1).sum() if weighted else 1.0
    model = xgb.XGBClassifier(n_estimators=100, max_depth=6, learning_rate=0.1,
                              random_state=42, eval_metric='logloss', scale_pos_weight=weight)
    model.fit(scaler.transform(X_train), y_train)
    predicted = model.predict(scaler.transform(X_test))

    return {
        'features': 'all' if use_outcome else 'no success/failure',
        'class weights': 'yes' if weighted else 'no',
        'accuracy': accuracy_score(y_test, predicted),
        'precision': precision_score(y_test, predicted, zero_division=0),
        'recall': recall_score(y_test, predicted, zero_division=0),
        'flagged': int(predicted.sum()),
        'attacks': int(y_test.sum()),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('data_dir', help='directory with login_attempts.csv')
    args = parser.parse_args()

    df = extract_features(args.data_dir)
    df['label'] = df['ip_address'].isin(fail2ban_ips(read_logins(args.data_dir))).astype(int)
    print(f"{len(df)} IP addresses, {df['label'].sum()} labelled as attacks\n")

    results = pd.DataFrame([evaluate(df, weighted, use_outcome)
                            for use_outcome in (False, True) for weighted in (False, True)])
    print(results.to_string(index=False, float_format=lambda v: f'{v:.3f}'))


if __name__ == '__main__':
    main()

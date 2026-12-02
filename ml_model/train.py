"""
Обучение модели детекции аномалий на CSE-CIC-IDS2018.

Что исправлено по сравнению с первой версией:
  * берём несколько дней датасета (каждый день — свой тип атак), а не первые
    100 000 строк одного файла, где почти всё было атакой (99,86 %);
  * выравниваем классы: из каждого дня одинаковое число нормы и атак;
  * удаляем дубликаты строк, чтобы одна и та же строка не попала и в train, и в test;
  * убираем Dst Port: в одном дне атака идёт на один порт, и модель запоминала
    «порт = атака» вместо поведения трафика;
  * кроме обычной проверки делаем проверку «на невиданной атаке»: учим на трёх
    днях, проверяем на четвёртом (leave-one-day-out).

Запуск (из корня проекта):
    python ml_model/train.py                # все CSV из data/
    python ml_model/train.py --per-day 40000
"""
import argparse
import glob
import json
import os

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (classification_report, confusion_matrix, f1_score,
                             precision_score, recall_score)
from sklearn.model_selection import train_test_split

# Колонки, которые нельзя давать модели: метка, время, идентификаторы и порт назначения
DROP_COLS = ['Label', 'Timestamp', 'Flow ID', 'Src IP', 'Dst IP', 'Src Port', 'Dst Port']
SEED = 42


def load_day(path, per_class):
    """Читает один день и берёт per_class нормы и per_class атак."""
    day = os.path.basename(path).replace('.csv', '')
    df = pd.read_csv(path, low_memory=False)
    df.columns = df.columns.str.strip()
    df = df[df['Label'] != 'Label']  # в некоторых файлах заголовок повторяется внутри

    labels = df['Label'].astype(str).str.strip()
    X = df.drop(columns=[c for c in DROP_COLS if c in df.columns])
    X = X.apply(pd.to_numeric, errors='coerce')
    X = X.replace([np.inf, -np.inf], np.nan)

    keep = X.notna().all(axis=1)
    X, labels = X[keep], labels[keep]

    # Удаляем полные дубликаты (признаки + метка)
    dup = pd.concat([X, labels.rename('Label')], axis=1).duplicated()
    X, labels = X[~dup], labels[~dup]

    benign = labels == 'Benign'
    n_b = min(per_class, benign.sum())
    n_a = min(per_class, (~benign).sum())
    idx = pd.concat([
        labels[benign].sample(n_b, random_state=SEED),
        # атаки берём пропорционально их типам внутри дня
        labels[~benign].groupby(labels[~benign], group_keys=False)
                       .apply(lambda s: s.sample(int(round(n_a * len(s) / (~benign).sum())),
                                                 random_state=SEED)),
    ]).index

    X, labels = X.loc[idx], labels.loc[idx]
    out = X.astype('float32')
    out['Label'] = labels.values
    out['Day'] = day
    print(f"  {day}: норма {n_b}, атаки {len(idx) - n_b} "
          f"({', '.join(sorted(labels[labels != 'Benign'].unique()))})")
    return out


def make_model():
    return RandomForestClassifier(n_estimators=100, max_depth=20, min_samples_leaf=2,
                                  class_weight='balanced', random_state=SEED, n_jobs=-1)


def metrics(y_true, y_pred):
    return {
        'precision': round(precision_score(y_true, y_pred, zero_division=0), 4),
        'recall': round(recall_score(y_true, y_pred, zero_division=0), 4),
        'f1': round(f1_score(y_true, y_pred, zero_division=0), 4),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--data', default='data', help='папка с CSV по дням')
    ap.add_argument('--per-day', type=int, default=50000, help='строк каждого класса на день')
    args = ap.parse_args()

    files = sorted(glob.glob(os.path.join(args.data, '*.csv')))
    if len(files) < 2:
        raise SystemExit(f"В {args.data} нужно минимум 2 CSV-файла по дням, найдено {len(files)}")

    print("1. Загрузка и выравнивание классов...")
    df = pd.concat([load_day(f, args.per_day) for f in files], ignore_index=True)
    # Оставляем только признаки, которые есть во всех днях
    features = [c for c in df.columns if c not in ('Label', 'Day')]
    # Признаки, постоянные во всём наборе, модели не нужны
    features = [c for c in features if df[c].nunique() > 1]
    y = (df['Label'] != 'Benign').astype(int)
    print(f"   Всего строк: {len(df)}, признаков: {len(features)}")
    print(f"   Норма: {(y == 0).sum()}, аномалии: {(y == 1).sum()}")

    report = {'days': [os.path.basename(f) for f in files], 'features': len(features)}

    print("\n2. Проверка «невиданная атака»: учим на остальных днях, проверяем на одном...")
    report['leave_one_day_out'] = {}
    for day in sorted(df['Day'].unique()):
        tr, te = df['Day'] != day, df['Day'] == day
        m = make_model().fit(df.loc[tr, features], y[tr])
        pred = m.predict(df.loc[te, features])
        r = metrics(y[te], pred)
        attacks = ', '.join(sorted(df.loc[te & (y == 1), 'Label'].unique()))
        report['leave_one_day_out'][day] = {**r, 'attacks': attacks}
        print(f"   {day} ({attacks}): recall {r['recall']:.3f}, F1 {r['f1']:.3f}")

    print("\n3. Основная модель: train/test 80/20 по всем дням...")
    X_train, X_test, y_train, y_test = train_test_split(
        df[features], y, test_size=0.2, random_state=SEED, stratify=df['Label'])
    clf = make_model().fit(X_train, y_train)
    y_pred = clf.predict(X_test)

    print("\nОтчёт по классификации:")
    print(classification_report(y_test, y_pred, target_names=['Normal', 'Anomaly'], digits=4))
    cm = confusion_matrix(y_test, y_pred)
    print("Матрица ошибок [[TN FP] [FN TP]]:")
    print(cm)

    # Recall по каждому типу атаки — что модель ловит хуже всего
    test_labels = df.loc[X_test.index, 'Label']
    per_attack = {}
    for lab in sorted(test_labels.unique()):
        mask = (test_labels == lab).values
        target = 0 if lab == 'Benign' else 1
        per_attack[lab] = round(float((y_pred[mask] == target).mean()), 4)
    print("\nДоля верно распознанных по типам трафика:")
    for lab, v in per_attack.items():
        print(f"   {lab:28s} {v:.4f}")

    report['holdout'] = {**metrics(y_test, y_pred),
                         'accuracy': round(float((y_pred == y_test).mean()), 4),
                         'confusion_matrix': cm.tolist(),
                         'per_label_accuracy': per_attack,
                         'train_rows': len(X_train), 'test_rows': len(X_test)}

    print("\n4. Финальная модель на всех данных и сохранение...")
    final = make_model().fit(df[features], y)
    joblib.dump(final, 'ml_model/model.pkl', compress=3)
    joblib.dump(features, 'ml_model/features.pkl')
    with open('ml_model/metrics.json', 'w', encoding='utf-8') as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print("Готово: ml_model/model.pkl, features.pkl, metrics.json")


if __name__ == '__main__':
    main()

# PhishShield ML Training Guide

This guide covers dataset ingestion, TF-IDF / character vectorization, model training, ensembles, SHAP explainability, and adaptive retraining in **PhishShield-Engine**.

---

## Architecture Overview

- **Vectorization (`src/features/vectorizer.py`)**: `TfidfVectorizer` supporting sublinear TF scaling, word bigrams (`ngram_range=(1, 2)`), bag-of-words (`bow`), and character n-grams (`tfidf_char`, `analyzer="char"`, `ngram_range=(3, 5)`) for obfuscated phishing text and URLs.
- **Deep Learning (`src/models/deep_learning.py`)**: Optional HuggingFace Transformer pipeline defaulting to `ealvaradob/bert-finetuned-phishing` (falls back gracefully to ML + heuristics if `transformers` is unavailable).
- **Vector Search (`src/models/vector_search.py`)**: Optional ChromaDB + `SentenceTransformer` (`all-MiniLM-L6-v2`) semantic similarity search with `n_results` clamped safely to collection count.
- **Preprocessing (`src/preprocessing/text_cleaner.py`)**: Vectorized pandas regex cleanup (`vectorized_clean`, `remove_stopwords_series`) and optional multiprocessing Porter stemming (`stem_series`).
- **Models (`src/models/train_models.py`)**: Multinomial Naive Bayes, Logistic Regression, calibrated LinearSVC (`CalibratedClassifierCV` sigmoid calibration for probability output), Random Forest, HistGradientBoosting (with SVD dimensionality guard for wide matrices), and LightGBM (when installed).
- **Ensembles (`src/models/ensemble.py`)**: Soft `VotingClassifier` and `StackingClassifier` (with `LogisticRegression` meta-estimator), persisted as `models/ensemble_model.pkl`.
- **Explainability (`src/models/explainability.py`)**: Extracts token weights via `shap.LinearExplainer`, `shap.TreeExplainer`, `CalibratedClassifierCV`/ensemble unwrapping, and native `MultinomialNB` log-probability feature attribution.

---

## Quick Start: Training Baseline Models

```bash
# Generate synthetic phishing/ham data and train all base models + voting ensemble
python scripts/train_pipeline.py --generate --ensemble
```

For quick development iterations on larger corpora (`data/raw/emails.csv`):

```bash
python scripts/train_pipeline.py --fast
```

> `--fast` defaults `sample_size` to `50000` and disables ensemble training. Pass `--sample_size 0` to keep all rows regardless of `--fast`.

---

## Pipeline Flags (`scripts/train_pipeline.py`)

### 1. Data Loading & Sub-sampling

```bash
python scripts/train_pipeline.py --dataset_path "data/raw/emails.csv" --sample_size 50000
```

### 2. Vectorizer Selection

- `tfidf` *(Default)*: Word TF-IDF with sublinear scaling and bigrams.
- `bow`: Bag-of-Words baseline.
- `tfidf_char`: Character n-grams (`3–5`) resilient against leet-speak and obfuscated URLs.

```bash
python scripts/train_pipeline.py --vectorizer tfidf_char
```

### 3. Ensembles (`voting` / `stacking`)

```bash
python scripts/train_pipeline.py --ensemble --ensemble_kind stacking
```

`predict.py` maps UI/API model aliases `"ensemble"`, `"ensemble_voting"`, and `"ensemble_stacking"` cleanly to `models/ensemble_model.pkl` when dedicated files are absent.

### 4. Hyperparameter Tuning & Feature/Vector Caching

```bash
python scripts/train_pipeline.py --tune --tune_iters 50 --cache_features --index_vectors
```

### 5. Porter Stemming

```bash
python scripts/train_pipeline.py --stem
```

---

## Evaluation, Drift Baseline & Registration

After training completes:
- `models/metrics.json` and `experiments/experiment_log.json` store per-model `accuracy`, `precision`, `recall`, `f1_score`, confusion matrices, and `best_model`.
- `models/drift_baseline.json` persists training `spam_ratio`, preprocessed `avg_text_length`, and top vocabulary for `DriftMonitor`.
- `src.models.registry.register_model()` versions new artifacts in `models/registry/registry.json` and archives previous active versions automatically.
- User feedback submitted via `/feedback` is saved to the `Feedback` SQLAlchemy table (`DATABASE_URL` / `data/phishshield.db`) and mirrored to `data/feedback/feedback_data.csv` for watermarked incremental retraining via `AdaptiveLearner`.

---

## Troubleshooting

| Issue | Solution |
| :--- | :--- |
| **Out of memory on large datasets** | Pass `--sample_size 50000` or `--fast`. |
| **Missing `'text'` column in custom CSV** | `src/utils/data_loader.py` auto-maps common column names (`message`, `content`, `body`, `v2`), excluding label columns. |
| **Stratified split error on tiny/imbalanced samples** | `split_data()` automatically falls back to unstratified splitting when any class has fewer than 2 samples. |
| **503 Models not trained** | Run `python scripts/train_pipeline.py --generate --ensemble` so `models/vectorizer.pkl` and `.pkl` models exist. |

---

**Maintainer**: VIPHACKER100 (Aryan Ahirwar)  
**Last Updated**: 2026-12-08

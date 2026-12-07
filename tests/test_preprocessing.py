"""Tests for text preprocessing."""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from src.preprocessing.text_cleaner import (
    to_lowercase,
    remove_punctuation,
    remove_numbers,
    remove_stopwords,
    remove_stopwords_series,
    tokenize,
    stem_tokens,
    stem_series,
    preprocess_text,
    vectorized_clean,
    preprocess_dataframe,
)


def test_to_lowercase():
    assert to_lowercase("HELLO World") == "hello world"


def test_remove_punctuation():
    assert remove_punctuation("Hello, World!") == "Hello World"


def test_remove_numbers():
    assert remove_numbers("Win 1000 dollars") == "Win  dollars"


def test_remove_stopwords():
    tokens = ["this", "is", "a", "test", "email"]
    filtered = remove_stopwords(tokens)
    assert "this" not in filtered
    assert "test" in filtered
    assert "email" in filtered


def test_tokenize():
    assert tokenize("hello world") == ["hello", "world"]


def test_stem_tokens():
    stems = stem_tokens(["running", "played", "happily"])
    assert "run" in stems
    assert "play" in stems


def test_preprocess_text():
    result = preprocess_text("FREE money!! Win $500 NOW")
    assert result  # not empty
    assert "!" not in result
    assert "500" not in result
    # all lowercase
    assert result == result.lower()


def test_preprocess_text_empty():
    result = preprocess_text("")
    assert result == ""


def test_vectorized_clean_and_stopwords_series():
    import pandas as pd

    series = pd.Series(["FREE!! Cash 123 http://evil.com", None])
    cleaned = vectorized_clean(series)
    assert len(cleaned) == 2
    assert cleaned.iloc[1] == ""
    assert "http" not in cleaned.iloc[0]
    assert "123" not in cleaned.iloc[0]

    stripped = remove_stopwords_series(pd.Series(["this is a phishing alert"]))
    assert "this" not in stripped.iloc[0].split()
    assert "phishing" in stripped.iloc[0].split()


def test_stem_series_multiprocess_pickles_cleanly():
    import pandas as pd

    series = pd.Series(["running away quickly", "clicked phishing links"])
    res = stem_series(series, n_jobs=2)
    assert len(res) == 2
    assert "run" in res.iloc[0]
    assert "click" in res.iloc[1]


def test_preprocess_dataframe_cleans_text_column():
    import pandas as pd

    df = pd.DataFrame(
        {
            "text": ["Click HERE to claim prize! 123", "Monthly team meeting"],
            "label": ["spam", "ham"],
        }
    )
    out = preprocess_dataframe(df)
    assert list(out.columns) == ["text", "label"]
    assert len(out) == 2
    assert "123" not in out["text"].iloc[0]
    assert out["text"].iloc[0] == out["text"].iloc[0].lower()
    assert set(out["label"]) == {"spam", "ham"}

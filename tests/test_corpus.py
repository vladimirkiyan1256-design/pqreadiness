"""Regression corpus: real vulnerability descriptions from the bankfin dataset.

The phrases were selected from records whose text mentions exactly one crypto
topic, so a mismatch points at the topic table rather than at a judgement call.
"""
import json
from pathlib import Path

import pytest

from pqreadiness.bankdata import TOPIC_RES, _clean_for_topics, _topics

CORPUS = Path(__file__).with_name("corpus") / "dataset_phrases.json"
DATA = json.loads(CORPUS.read_text(encoding="utf-8"))


def test_corpus_has_every_topic_and_some_negatives():
    covered = {item["topic"] for item in DATA["phrases"]}
    assert covered == set(TOPIC_RES)
    assert len(DATA["negatives"]) >= 3
    assert len(DATA["phrases"]) >= 20


@pytest.mark.parametrize("item", DATA["phrases"], ids=lambda item: item["topic"])
def test_corpus_phrase_keeps_its_topic(item):
    topics = set(_topics(item["text"]))
    assert item["topic"] in topics, (item["topic"], sorted(topics), item["text"][:120])


@pytest.mark.parametrize("text", DATA["negatives"])
def test_corpus_negative_has_no_topic(text):
    assert _topics(text) == (), (sorted(_topics(text)), text[:120])


@pytest.mark.parametrize("text", DATA["ioc_negatives"])
def test_corpus_ioc_negative_has_no_topic(text):
    """Indicator layers keep an algorithm name only where a use is stated."""
    assert _topics(_clean_for_topics(text)) == (), (sorted(_topics(_clean_for_topics(text))), text[:120])

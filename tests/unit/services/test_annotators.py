"""The annotator registry: lookup by name and CI detection in registry order."""

from workbench_agent.services import annotators
from workbench_agent.services.annotators import (
    AnnotationOutcome,
    Annotator,
    annotator_names,
    detect_annotator,
    get_annotator,
)


def _annotator(name, variable):
    class Fake(Annotator):
        @classmethod
        def detect(cls, env):
            return env.get(variable) == "true"

        def write(self, results, path, env):
            return AnnotationOutcome(annotated=0)

    Fake.name = name
    return Fake


def test_registered_annotators():
    assert annotator_names() == ["github", "gitlab", "json", "sarif"]
    assert detect_annotator({"GITLAB_CI": "true"}).name == "gitlab"


def test_lookup_and_detection_order(monkeypatch):
    first, second = _annotator("one", "ONE_CI"), _annotator("two", "TWO_CI")
    monkeypatch.setattr(annotators, "ANNOTATORS", [first, second])

    assert annotator_names() == ["one", "two"]
    assert get_annotator("two") is second
    assert get_annotator("three") is None
    assert detect_annotator({"ONE_CI": "true", "TWO_CI": "true"}) is first
    assert detect_annotator({"TWO_CI": "true"}) is second
    assert detect_annotator({}) is None

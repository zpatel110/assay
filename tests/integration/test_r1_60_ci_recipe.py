import re
from pathlib import Path

_PRIVATE_KEY_BANNER = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY")
_GH_COMMAND = re.compile(r"(?<![A-Za-z0-9_])gh(?![A-Za-z0-9_])")


def test_s1_ci_recipe_contains_ruleset_guidance() -> None:
    ruleset_sentence = (
        "Use a required-workflow ruleset so pull-request code cannot change "
        "the evidence workflow."
    )
    paid_plan_sentence = "A required-workflow ruleset may require a paid hosting plan."
    fallback_sentence = (
        "The fallback is a workflow_run workflow triggered from a protected branch."
    )

    repository_root = Path(__file__).resolve().parents[2]
    recipe_path = repository_root / "docs" / "assay-s1-ci-recipe.md"
    assert recipe_path.is_file()
    text = recipe_path.read_text("utf-8")

    assert ruleset_sentence in text
    assert paid_plan_sentence in text
    assert fallback_sentence in text
    assert "Not run, needs credentials" in text
    assert _PRIVATE_KEY_BANNER.search(text) is None
    assert _GH_COMMAND.search(text) is None

#!/usr/bin/env python3
"""Repository内Router Skillのportableな最低契約を検証する。"""

from pathlib import Path


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    skill = root / ".agents/skills/zero-trust-router/SKILL.md"
    metadata = root / ".agents/skills/zero-trust-router/agents/openai.yaml"
    text = skill.read_text(encoding="utf-8")
    ui = metadata.read_text(encoding="utf-8")
    required = (
        text.startswith("---\nname: zero-trust-router\n"),
        "description:" in text,
        "[TODO" not in text,
        "$zero-trust-router" in ui,
        "display_name:" in ui,
        "short_description:" in ui,
        "mastery.yaml" in text,
    )
    if not all(required):
        raise SystemExit("Router SkillのfrontmatterまたはUI metadataが不正です")
    print("検証済み: zero-trust-router skill package")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

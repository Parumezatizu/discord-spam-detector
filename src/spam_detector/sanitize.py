"""外部APIに送るテキストの最小化・マスキング。

方針:
- メンション（@user / @role / @everyone / @here）はプレースホルダに置換する。
- メールアドレス・電話番号・クレジットカード番号らしき数字列をマスクする。
- 制御文字・ゼロ幅文字・双方向制御文字を除去し、過剰な空白を詰める。
- URL は残す（フィッシング判定にドメイン情報が必要だが、極端に長いものは切る）。
"""

from __future__ import annotations

import re

_MENTION_RE = re.compile(r"<@!?\d+>|<@&\d+>|@(?:everyone|here)")
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")
# 電話番号: 国際接頭辞・ハイフン・空白区切りに対応（090-1234-5678, +81 90-1234-5678 など）
_PHONE_RE = re.compile(r"(?<!\d)(?:\+?\d{1,3}[- \u00a0]?)?(?:\(?\d{1,4}\)?[- \u00a0]?)\d{2,4}[- \u00a0]?\d{3,4}[- \u00a0]?\d{0,4}(?!\d)")
_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_URL_RE = re.compile(r"https?://\S+")
# 制御文字に加え、プロンプトインジェクションの難読化に使われるゼロ幅・双方向制御も落とす
_CONTROL_RE = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f"
    r"\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]"
)


def truncate_url(url: str, limit: int = 120) -> str:
    if len(url) <= limit:
        return url
    return url[:limit] + "…"


def _mask_phone(match: re.Match[str]) -> str:
    """数字が10桁未満のものは電話番号とみなさない（年号・短い番号の誤マスク防止）。"""
    if sum(ch.isdigit() for ch in match.group(0)) >= 10:
        return "[phone]"
    return match.group(0)


def sanitize_for_api(text: str, max_chars: int = 1500) -> str:
    """Jev に送る前に本文を最小化する。公開可能な形に整えること。"""
    t = _CONTROL_RE.sub(" ", text)
    t = _MENTION_RE.sub("@user", t)
    t = _URL_RE.sub(lambda m: truncate_url(m.group(0)), t)
    t = _EMAIL_RE.sub("[email]", t)
    t = _PHONE_RE.sub(_mask_phone, t)
    t = _CARD_RE.sub("[card]", t)
    t = re.sub(r"[ \t]+", " ", t)
    t = "\n".join(line.strip() for line in t.splitlines())
    t = t.strip()
    if len(t) > max_chars:
        t = t[:max_chars] + "…"
    return t


def excerpt_for_log(text: str, chars: int = 120) -> str:
    """検知ログ用の抜粋。送信時と同じマスキングを通す。"""
    return sanitize_for_api(text, max_chars=chars)

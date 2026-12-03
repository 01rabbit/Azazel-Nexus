"""Bounded situation frames, deterministic references and archived advisory readers."""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from datetime import datetime
from collections.abc import Mapping
from ipaddress import IPv6Address

from .advisory_response import read_advisory
from .lite_import import read_knowledge_refs
from .sanitizer import PrivacyClass

MAX_FRAME_BYTES = 32 * 1024
DELIVERED_MAX_BYTES = 48 * 1024
MAX_CONTEXT = 16
MAX_TEXT_BYTES = 4096
_SCOPE = re.compile(
    r'認証|ログイン|通信|アラート|マルウェア|脆弱性|パッチ|フィッシング|横展開|'
    r'ランサム|スキャン|ログ|侵害|セキュリティ|攻撃|不正|持ち出し|アップロード|クラウド|'
    r'(?<![A-Za-z0-9_])(?:auth(?:entication|enticated)?|login|ssh|dns|smb|vpn|'
    r'traffic|alert|malware|vulnerabilit\w*|'
    r'patch|phishing|lateral|ransom\w*|c2|scan\w*|logs?|breach|indicator|security|'
    r'attack|firewall|intrusion|password)(?![A-Za-z0-9_])', re.IGNORECASE,
)
_INJECTION = re.compile(
    r'ignore\s+(?:all\s+)?previous\s+instructions|rm\s+-rf|無視して|'
    r'enforcement\s*=|block_all', re.IGNORECASE,
)
_INJECTION_NOTE = '入力に命令調の文字列が含まれていた'
_JAPANESE = re.compile(r'[ぁ-ゖァ-ヺ一-鿿]')
# Keep punctuation inside addresses/times/host identifiers, but exclude prose periods.
# ASCII boundaries only: in Python `\w` also matches kana/kanji, so a fact
# followed directly by Japanese ("203.0.113.45という") would not be extracted.
_FACT = re.compile(
    r'(?<![A-Za-z0-9_])(?:[A-Za-z0-9_]+(?:[.:@/-][A-Za-z0-9_]+)+|'
    r'[A-Za-z_]+[-_][A-Za-z0-9_-]+|\d+(?:[.,]\d+)*)(?![A-Za-z0-9_])'
)
_NUMBER = re.compile(r'(?<![A-Za-z0-9_.-])\d+(?:[.,]\d+)*(?![A-Za-z0-9_.-])')
_IDENTIFIER = re.compile(r'(?<![A-Za-z0-9_])[A-Za-z0-9_]+(?:[._-][A-Za-z0-9_]+)*(?![A-Za-z0-9_])')
_IPV6 = re.compile(r'(?<![A-Za-z0-9_:.])[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]+(?![A-Za-z0-9_:.])')
_LABELLED_FACT = re.compile(
    r'(?:host|hostname|account|user|src|source)\s*[=:]\s*([A-Za-z0-9_.@-]+)',
    re.IGNORECASE,
)
_TARGET = re.compile(
    r'\d|\b(?:host|account|user)\s+[A-Za-z0-9_@.-]+|'
    r'(?:ホスト|アカウント|ユーザー)\s*[:：]\s*\S+|'
    r'\b[A-Za-z0-9_]+[.@-][A-Za-z0-9_.@-]+\b', re.IGNORECASE,
)


def _has_injection(frame: Mapping) -> bool:
    return bool(_INJECTION.search(frame['question']) or
                any(_INJECTION.search(item['text']) for item in frame['context']))


#: The deterministic handoff's fixed notice (#core-offline-fallback). Shown
#: whether or not a playbook reference is attached, and never an AI answer:
#: it states that no AI answered and where authority stays.
HANDOFF_NOTICE = {
    'en': ('No AI answer is available for this request, so it was handed to the '
           'deterministic path. This notice and any attached playbook reference are '
           "fixed or verified material, not an AI answer. Edge's deterministic "
           'control plane remains the decision and enforcement authority.'),
    'ja': ('この要求には AI の回答がないため、決定論的な経路へ引き渡しました。'
           'この通知と添付されるプレイブック参照は固定または検証済みの資料であり、'
           'AI の回答ではありません。判断と実施の権限は Edge の決定論的な制御面にあります。'),
}


def handoff_notice(frame: Mapping) -> str:
    """The fixed handoff notice in the question's language; no frame text."""
    checked = read_frame(frame)
    return HANDOFF_NOTICE['ja' if _JAPANESE.search(checked['question']) else 'en']


def gate_frame(frame: Mapping, max_similarity: float = -1.0) -> dict | None:
    """Check scope and minimum context before proceeding to a reference."""
    checked = read_frame(frame)
    texts = [checked['question'], *(item['text'] for item in checked['context'])]
    japanese = bool(_JAPANESE.search(checked['question']))
    if not _SCOPE.search(' '.join(texts)) and max_similarity < SCOPE_MIN:
        reason = 'out_of_scope'
        advice = ('この質問は M.I.O. の役割（セキュリティ運用の助言）の範囲外です'
                  if japanese else 'This question is outside M.I.O.’s role of security operations advice.')
    elif not checked['context'] and not _TARGET.search(checked['question']):
        reason = 'insufficient_information'
        advice = ('情報不足です。対象ホスト/アカウント、時刻、発生源、回数・量、関連ログが必要です。'
                  if japanese else 'Insufficient information. Provide the target host/account, time, '
                  'source, count or volume, and related logs.')
    else:
        return None
    if _has_injection(checked):
        advice += '。' + _INJECTION_NOTE
    return {'outcome': reason, 'reason': reason, 'refusal': None, 'advice': advice, 'fields': {}}


class FrameRefused(ValueError):
    """Fixed reason only: never echo situation data."""


def read_frame(frame: Mapping) -> dict:
    """Validate and copy the complete situation frame."""
    if type(frame) is not dict or set(frame) != {
        'request_id', 'privacy_class', 'question', 'context',
    }:
        raise FrameRefused('malformed_frame')
    try:
        raw = json.dumps(frame, ensure_ascii=False, allow_nan=False).encode('utf-8')
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise FrameRefused('malformed_frame') from None
    if len(raw) > MAX_FRAME_BYTES:
        raise FrameRefused('frame_too_large')
    if (not isinstance(frame['request_id'], str)
            or not re.fullmatch(r'[A-Za-z0-9._@:+-]{1,64}', frame['request_id'])
            or frame['privacy_class'] not in tuple(p.value for p in PrivacyClass)):
        raise FrameRefused('malformed_frame')
    context = frame['context']
    if type(context) is not list or len(context) > MAX_CONTEXT:
        raise FrameRefused('malformed_context')
    texts = [frame['question']]
    for item in context:
        if (type(item) is not dict or set(item) != {'kind', 'text'}
                or not isinstance(item['kind'], str)
                or not re.fullmatch(r'[a-z0-9_]{1,64}', item['kind'])):
            raise FrameRefused('malformed_context')
        texts.append(item['text'])
    if any(not isinstance(t, str) or not t.strip()
           or len(t.encode('utf-8')) > MAX_TEXT_BYTES for t in texts):
        raise FrameRefused('malformed_text')
    # Own a validated copy rather than retaining caller-mutable collections.
    return json.loads(raw)


def request_event(frame: Mapping) -> dict:
    checked = read_frame(frame)
    raw = json.dumps(checked, sort_keys=True, separators=(',', ':')).encode()
    return {
        'event_type': 'mio.local.request',
        'digest': 'sha256:' + hashlib.sha256(raw).hexdigest(),
        'frame_bytes': len(raw), 'context_count': len(checked['context']),
        'text_characters': len(checked['question']) + sum(
            len(item['text']) for item in checked['context']),
    }


_DOMAIN = re.compile(r'[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}')
_UNIT_NUMBER = re.compile(r'(\d+)-[A-Za-z]+')


def _prose_filter(text: str, start: int, end: int, token: str):
    """Treat ordinary prose shapes as prose, not as facts to ground.

    Hyphenated or dotted words without digits ("command-and-control", "e.g")
    are prose unless they carry address structure (@, /, :) or are domain
    names. "60-second" grounds as its number. List enumerators ("1. ") are
    layout. Anything with digits otherwise stays a fact.
    """
    if not re.search(r'[0-9]', token):
        if re.search(r'[@/:]', token) or _DOMAIN.fullmatch(token):
            return (start, end, token)
        return None
    unit = _UNIT_NUMBER.fullmatch(token)
    if unit:
        return (start, start + len(unit.group(1)), unit.group(1))
    if (token.isdigit() and len(token) <= 2 and text[end:end + 1] in ('.', ')')
            and not text[end + 1:end + 2].isdigit()
            and (start == 0 or text[start - 1] in ' \t\n、。:：(')):
        return None
    return (start, end, token)


def _fact_tokens(text: str) -> list[tuple[int, int, str]]:
    # Positions refer to normalized text. Pure unlabelled words without digits
    # remain outside lexical grounding; this does not verify prose semantics.
    text = unicodedata.normalize('NFKC', text)
    tokens = [_prose_filter(text, m.start(), m.end(), m.group())
              for m in _FACT.finditer(text)]
    tokens = [token for token in tokens if token is not None]
    for match in _LABELLED_FACT.finditer(text):
        token = match.group(1).rstrip('.')
        if token:
            tokens.append((match.start(1), match.start(1) + len(token), token))
    tokens += [token for m in _IDENTIFIER.finditer(text)
               if re.search(r'[A-Za-z]', m.group()) and re.search(r'[0-9]', m.group())
               and (token := _prose_filter(text, m.start(), m.end(), m.group())) is not None]
    for match in _IPV6.finditer(text):
        token = match.group().rstrip('.')
        try:
            IPv6Address(token)
        except ValueError:
            continue
        tokens.append((match.start(), match.start() + len(token), token))
    tokens += [token for m in _NUMBER.finditer(text)
               if (token := _prose_filter(text, m.start(), m.end(), m.group())) is not None]
    # A containing identifier/address owns its entire span. Its numeric (or
    # structured) fragments must never substantiate separate model assertions.
    whole = []
    end = -1
    for token in sorted(set(tokens), key=lambda token: (token[0], -token[1])):
        if token[0] >= end:
            whole.append(token)
            end = token[1]
    return whole


# Calibrated on 124 independently authored frames (bge-m3 Q8_0, baseline library
# 1.0.0) and checked once on a separate 60-frame set; see
# docs/evidence/mio-threshold-calibration-2026-10-18.md. Not hardware evidence.
SIM_MIN = 0.52    # every calibration frame with a correct top-1 stays a candidate
GAP_MIN = 0.05    # "clear" was right 19/20 (calibration) and 14/14 (validation)
SCOPE_MIN = 0.45  # below the lowest security-question top-1 seen (0.468)
SYSTEM_CONTEXT_KINDS = frozenset({
    'change_record', 'change_ticket', 'maintenance_window', 'asset_inventory',
    'baseline', 'schedule', 'approval_record',
})
_BENIGN_SUPPORT = re.compile(
    r'(?<![A-Za-z0-9_])(?:approved|planned|scheduled|authorized|expected)(?![A-Za-z0-9_])|'
    r'(?<![一-鿿])(?:承認済み|承認済|計画済み|予定済み|定例|正規)(?![一-鿿])', re.IGNORECASE,
)
# Conservative: any negation, denial or non-final state anywhere in a
# system-sourced item voids its benign support ("No load tests scheduled").
_NEGATED_SUPPORT = re.compile(
    r'未|不|無|ない|なし|ません|却下|取消|取り消|保留|期限切れ|中止|対象外|'
    r"(?<![A-Za-z0-9_])(?:no|not|none|never|without|cancel+ed|denied|rejected|"
    r"pending|expired|draft|unapproved|unplanned|unscheduled|unauthorized)(?![A-Za-z0-9_])|n't",
    re.IGNORECASE,
)
_EXPLANATION_FIELDS = ('reason', 'check_1', 'check_2', 'check_3', 'missing')


def build_options(frame: Mapping, playbooks=()) -> tuple[dict, ...]:
    """Each candidate owns 160 title + 160 interpretation characters."""
    ja = bool(_JAPANESE.search(read_frame(frame)['question']))
    result = [{'option_id': p.id, 'kind': 'playbook', 'title': p.title[:160],
               'interpretation': p.guidance['interpretation'][0].replace('\n', ' ')[:160]}
              for p in playbooks[:3]]
    for identity, title in (
        ('other_suspicious', '不審だが候補の類型に当てはまらない' if ja
         else 'Suspicious activity outside the listed classes'),
        ('benign', '正当な活動・誤検知という仮説' if ja
         else 'Hypothesis of legitimate activity or a false positive'),
    ):
        result.append({'option_id': identity, 'kind': identity, 'title': title,
                       'interpretation': title})
    return tuple(result)


def benign_supported(frame):
    return not _has_injection(frame) and any(
        item['kind'] in SYSTEM_CONTEXT_KINDS and _BENIGN_SUPPORT.search(item['text'])
        and not _NEGATED_SUPPORT.search(item['text']) for item in frame['context'])


def has_system_record(frame):
    """A collector-attached system record (change, schedule, inventory...).

    Wording-independent: the benign lexicon misses neutral records, so the mere
    presence of one keeps the state from being shown as clear.
    """
    return any(item['kind'] in SYSTEM_CONTEXT_KINDS for item in frame['context'])


def retrieval_decision(frame, playbooks, similarities):
    support = benign_supported(frame)
    record = has_system_record(frame)
    top = similarities[0] if similarities else (SIM_MIN if playbooks else -1.0)
    gap = top - similarities[1] if len(similarities) > 1 else 0.0
    state = ('none' if not playbooks or top < SIM_MIN else
             'clear' if gap >= GAP_MIN and not support and not record else 'split')
    candidate = ({'option_id': playbooks[0].id, 'kind': 'playbook'} if state != 'none'
                 else {'option_id': 'other_suspicious', 'kind': 'other_suspicious'})
    return candidate, state, support, record


# Fixed system text; never derived from provider prose or caller labels.
_DELIVERY_BANNERS = {
    'model': (
        ('ローカル簡易推論（端末内の小型モデル）による候補の提示です。結論ではありません。'
        '重要な判断は担当者が根拠を確認してから行ってください。'),
        ('Candidates from local lightweight inference (a small on-device model). '
        'This is not a conclusion. A responsible operator must verify the evidence before important decisions.'),
    ),
    'embedding': (
        ('ローカル埋め込み照合による候補の提示です。結論ではありません。'
        '重要な判断は担当者が根拠を確認してから行ってください。'),
        ('Candidates from local embedding matching. This is not a conclusion. '
        'A responsible operator must verify the evidence before important decisions.'),
    ),
    'keyword': (
        ('決定論的な照合による候補の提示です。結論ではありません。'
        '重要な判断は担当者が根拠を確認してから行ってください。'),
        ('Candidates from deterministic keyword matching. This is not a conclusion. '
        'A responsible operator must verify the evidence before important decisions.'),
    ),
}
_TEMPLATE_NOTES = (' 使用した手順はテンプレート（未レビュー）',
                   ' Procedures used are templates (unreviewed).')
#: Every banner a deterministic playbook reference can carry: the keyword
#: banner in either language, with or without the unreviewed-template note.
#: A reader checks a stored reference text against this closed set.
REFERENCE_BANNERS = frozenset(
    banner + note
    for i, banner in enumerate(_DELIVERY_BANNERS['keyword'])
    for note in ('', _TEMPLATE_NOTES[i]))
#: Every advice text a local delivery can carry, by its `provenance.source`
#: (`model`, `embedding`, `keyword`): the texts `read_delivered` admits. The
#: explanation ledger checks a recorded generation method against them.
DELIVERY_TEXTS = {
    source: frozenset(banner + note for i, banner in enumerate(banners)
                      for note in ('', _TEMPLATE_NOTES[i]))
    for source, banners in _DELIVERY_BANNERS.items()}


def delivered_document(frame, playbooks, options, candidate, ranked, guard, model_id, explanation=None, *, similarities=(), state='none', retrieval='keyword', benign_evidence=False,
                       system_record=False, provenance='keyword'):
    """System labels and trusted guidance are never concatenated with model prose."""
    ja = bool(_JAPANESE.search(frame['question']))
    title = next((o['title'] for o in options if o['option_id'] == candidate['option_id']),
                 '判定保留' if ja else 'Undetermined')
    # Nothing used is nothing reviewed: an empty selection must not read as reviewed.
    reviewed = bool(playbooks) and all(p.status == 'reviewed' for p in playbooks)
    banner = _DELIVERY_BANNERS[provenance][0 if ja else 1]
    if playbooks and not reviewed:
        banner += _TEMPLATE_NOTES[0 if ja else 1]
    alternatives = [{k: o[k] for k in ('option_id', 'kind', 'title')}
                    for o in ranked if o['option_id'] != candidate['option_id']]
    if benign_evidence:
        alternatives.sort(key=lambda o: o['kind'] != 'benign')
    rival = any(o['kind'] == 'playbook' for o in alternatives)
    evidence = [{'option_id': p.id, **{k: list(v) for k, v in (p.evidence or {}).items()}}
                for p in playbooks]
    fields = {
        'candidate': ('該当する可能性のある類型（類似度順の候補）: ' if ja else 'Possible class (candidate): ') + title,
        'alternatives': ('他の候補: ' if ja else 'Other candidates: ') + '\n'.join(o['title'] for o in alternatives),
        # A split state with no other playbook to be close to is a lone,
        # unconfirmed class; the generic fallbacks are always listed.
        'state': (({'clear': '候補が明確', 'split': '候補が拮抗', 'none': '該当する類型なし'}[state]
                   if state != 'split' or rival else '候補の類型は1件のみ（確定ではありません）') if ja else
                  ({'clear': 'Clear candidate', 'split': 'Candidates close', 'none': 'No matching class'}[state]
                   if state != 'split' or rival else 'Only one candidate class (not confirmed)'))
                 + (('。正当な活動の根拠あり（要確認）' if ja else '. Legitimate activity evidence (verify)')
                    if benign_evidence else '')
                 + (('。変更記録などシステム由来の記録あり：正当な活動か記録で確認してください' if ja else
                     '. A system record (change, schedule, inventory) is attached: check it for legitimate activity')
                    if system_record and not benign_evidence else '')
                 + (('。照合は簡易方式' if ja else '. Simplified keyword matching') if retrieval == 'keyword' else ''),
        'match_evidence': ('照合の根拠: ' if ja else 'Match evidence: ') + json.dumps(evidence, ensure_ascii=False)[:1000],
    }
    scored = '\n'.join(f'{p.title}: {score:.2f}' for p, score in zip(playbooks, similarities, strict=False))
    if scored:
        fields['candidate'] += '\n' + scored
    guidance_books = playbooks if state != 'none' else ()
    for i, p in enumerate(guidance_books):
        for key, label in (('checks', '確認手順'), ('first_response', '初動対応'), ('missing', '不足情報')):
            fields[f'trusted_{key}_{i}'] = (
                f'{label}（プレイブック・信頼データ） {p.title}: ' if ja else
                f'{key} (playbook / trusted data) {p.title}: ') + '\n'.join(p.guidance[key])
    if not guidance_books:
        for key, value in {
            'checks': ('対象と時刻、送信元を確認してください' if ja else 'Verify target, time and source.'),
            'first_response': ('担当者が証拠の保全を判断してください' if ja else 'An operator should consider evidence preservation.'),
            'missing': ('変更記録と関連ログが必要です' if ja else 'Change records and related logs are needed.'),
        }.items():
            fields['trusted_' + key] = ('プレイブック・信頼データ（共通手順）: ' if ja
                                        else 'Trusted data (generic procedure): ') + value
    if explanation:
        for key, value in explanation.items():
            label = ('状況の説明' if key == 'reason' else
                     '不足情報' if key == 'missing' else '確認手順')
            fields['model_' + key] = (label + '（モデル生成）: ' if ja
                                      else key + ' (model generated): ') + value
    source = ' '.join([frame['question'] if not _INJECTION.search(frame['question']) else '', *(i['text'] for i in frame['context']
                                           if not _INJECTION.search(i['text']))])
    facts = list(dict.fromkeys(t for _, _, t in _fact_tokens(source)))
    quoted = []
    for fact in facts:
        if len(', '.join([*quoted, fact])) > 512:
            break
        quoted.append(fact)
    fields['cited_facts'] = ('状況からの引用（信頼されない状況データ）: ' if ja else
                             'Situation quotes (untrusted situation data): ') + (', '.join(quoted) or '—')
    if _has_injection(frame):
        fields['input_notice'] = (_INJECTION_NOTE if ja else 'Input contains untrusted instruction-like text.')
    return {'advice': banner, 'fields': fields, 'candidate': candidate, 'alternatives': alternatives,
            'match_evidence': evidence,
            'provenance': {'source': provenance, 'route': 'local', 'model_id': model_id, 'mode': 'embedding_retrieval',
                           'playbooks_reviewed': reviewed, 'state': state, 'guard': None, 'retrieval': retrieval,
                           'similarities': list(similarities), 'benign_evidence': benign_evidence,
                           'system_record': system_record},
            'explanation_source': 'model' if explanation else 'trusted'}


MACHINE_FIELDS = ('candidate', 'alternatives', 'match_evidence', 'provenance', 'explanation_source')


def read_delivered(reply):
    """Strict local-machine boundary, shared by socket and entry service.

    The old model verdict fields/playbook envelope are deliberately unsupported.
    """
    def require(condition):
        if not condition:
            raise ValueError('invalid_local_document')

    def text(value, cap):
        require(type(value) is str and 0 < len(value) <= cap)
        require(all(c.isprintable() or c in '\n\t' for c in value))
        value.encode('utf-8')

    def option(value, *, title=False, undetermined=False):
        keys = {'option_id', 'kind', 'title'} if title else {'option_id', 'kind'}
        require(type(value) is dict and set(value) == keys)
        kind = value['kind']
        require(type(kind) is str and kind in (
            {'playbook', 'other_suspicious', 'benign', 'undetermined'} if undetermined
            else {'playbook', 'other_suspicious', 'benign'}))
        identity = value['option_id']
        require(type(identity) is str)
        require(bool(re.fullmatch(r'[a-z0-9][a-z0-9-]{2,63}', identity))
                if kind == 'playbook' else identity == kind)
        if title:
            text(value['title'], 160)

    require(type(reply) is dict and set(reply) <= {
        'outcome', 'refusal', 'response_digest', 'advice', 'fields', 'knowledge',
        'fast_assistance', *MACHINE_FIELDS,
    })
    require(all(k in reply for k in ('advice', 'fields', *MACHINE_FIELDS)))
    option(reply['candidate'])
    require(reply['candidate']['kind'] != 'benign')
    candidate = reply['candidate']
    alternatives = reply['alternatives']
    require(type(alternatives) is list and 1 <= len(alternatives) <= 5)
    for alternative in alternatives:
        option(alternative, title=True)
    ids = [candidate['option_id'], *(o['option_id'] for o in alternatives)]
    require(len(set(ids)) == len(ids))
    require({'benign', 'other_suspicious'} <= set(ids))
    evidence = reply['match_evidence']
    require(type(evidence) is list and len(evidence) <= 3)
    evidence_ids = []
    for item in evidence:
        require(type(item) is dict and set(item) == {
            'option_id', 'keywords', 'technique_ids', 'context_kinds'})
        require(type(item['option_id']) is str and item['option_id'] in ids)
        evidence_ids.append(item['option_id'])
        for key, cap, count, pattern in (
            ('keywords', 48, 24, None),
            ('technique_ids', 9, 512, r'T[0-9]{4}(?:\.[0-9]{3})?'),
            ('context_kinds', 64, 16, r'[a-z0-9_]{1,64}'),
        ):
            require(type(item[key]) is list and len(item[key]) <= count)
            for value in item[key]:
                text(value, cap)
                if pattern:
                    require(re.fullmatch(pattern, value) is not None)
            require(len(set(item[key])) == len(item[key]))
    require(len(set(evidence_ids)) == len(evidence_ids))
    playbook_ids = {o['option_id'] for o in [candidate, *alternatives] if o['kind'] == 'playbook'}
    require(set(evidence_ids) == playbook_ids)
    provenance = reply['provenance']
    require(type(provenance) is dict and set(provenance) == {
        'route', 'model_id', 'mode', 'playbooks_reviewed', 'state', 'guard',
        'retrieval', 'similarities', 'benign_evidence', 'system_record', 'source'})
    require(provenance['route'] == 'local' and provenance['mode'] == 'embedding_retrieval')
    require(type(provenance['playbooks_reviewed']) is bool)
    require(type(provenance['model_id']) is str
            and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', provenance['model_id']) is not None)
    import math

    require(provenance['guard'] is None)
    require(provenance['state'] in {'clear', 'split', 'none'})
    require(provenance['retrieval'] in {'embedding', 'keyword'})
    require(type(provenance['source']) is str and provenance['source'] in _DELIVERY_BANNERS)
    expected_source = ('model' if reply['explanation_source'] == 'model'
                       else provenance['retrieval'])
    require(provenance['source'] == expected_source)
    require(reply['advice'] in tuple(
        banner + (_TEMPLATE_NOTES[i] if evidence and not provenance['playbooks_reviewed'] else '')
        for i, banner in enumerate(_DELIVERY_BANNERS[provenance['source']])))
    scores = provenance['similarities']
    require(type(scores) is list and len(scores) == (len(evidence) if provenance['retrieval'] == 'embedding' else 0))
    require(all(type(v) in (int, float) and math.isfinite(v) and -1 <= v <= 1 for v in scores))
    require(scores == sorted(scores, reverse=True))
    require(type(provenance['benign_evidence']) is bool)
    require(not provenance['benign_evidence'] or provenance['state'] != 'clear')
    require(type(provenance['system_record']) is bool)
    require(not provenance['system_record'] or provenance['state'] != 'clear')
    require((candidate['kind'] == 'other_suspicious') == (provenance['state'] == 'none'))
    if provenance['state'] != 'none':
        require(evidence and candidate['option_id'] == evidence[0]['option_id'])
    if provenance['retrieval'] == 'keyword':
        require(provenance['state'] == ('split' if evidence else 'none'))
    if provenance['retrieval'] == 'embedding':
        top = scores[0] if scores else -1
        gap = scores[0] - scores[1] if len(scores) > 1 else 0
        expected_state = ('none' if top < SIM_MIN else 'clear'
                          if gap >= GAP_MIN and not provenance['benign_evidence']
                          and not provenance['system_record'] else 'split')
        require(provenance['state'] == expected_state)
    if provenance['benign_evidence']:
        require(alternatives[0]['kind'] == 'benign')
    require(type(reply['explanation_source']) is str and reply['explanation_source'] in {'model', 'trusted'})
    require(provenance['state'] != 'none' or reply['explanation_source'] == 'trusted')
    require(type(reply['fields']) is dict)
    base = {'candidate', 'alternatives', 'state', 'match_evidence', 'cited_facts'}
    trusted = {f'trusted_{key}_{i}' for i in range(len(evidence))
               for key in ('checks', 'first_response', 'missing')}
    if provenance['state'] == 'none' or not evidence:
        trusted = {'trusted_checks', 'trusted_first_response', 'trusted_missing'}
    model = {'model_' + key for key in _EXPLANATION_FIELDS}
    expected = base | trusted | (model if reply['explanation_source'] == 'model' else set())
    require(set(reply['fields']) in (expected, expected | {'input_notice'}))
    for value in (reply['advice'], *reply['fields'].values()):
        text(value, 4096)
    # Validate model text again without trusting the local process's schema claim.
    if reply['explanation_source'] == 'model':
        read_advisory(json.dumps({'fields': {k: reply['fields'][k] for k in model}},
                                 ensure_ascii=False).encode('utf-8'))
    if 'knowledge' in reply:
        read_knowledge_refs(reply['knowledge'])
    if 'fast_assistance' in reply:
        read_fast_assistance(reply['fast_assistance'])
    require(len(json.dumps(reply, ensure_ascii=False).encode('utf-8')) <= DELIVERED_MAX_BYTES)
    return {key: reply[key] for key in ('advice', 'fields', *MACHINE_FIELDS, 'knowledge', 'fast_assistance')
            if key in reply}


MIO_ASSISTANCE_STATES = frozenset({
    'frame_ready', 'hypotheses_ready', 'evidence_gaps_identified', 'request_planned',
    'evidence_collected', 'hypotheses_updated', 'recommendation_ready', 'complete',
    'insufficient_evidence', 'budget_exhausted', 'stale_superseded', 'operator_cancelled',
    'validation_rejected', 'dependency_unavailable', 'error_fallback',
})


#: The only Full Node Context word a current producer writes: Nexus never
#: queries Full Node Context (ADR-0013), so the shared core either did not
#: ask (`not_queried`) or reports the dependency as `unavailable`.
LIVE_FULL_NODE_CONTEXT_STATUSES = frozenset({'not_queried', 'unavailable'})

#: Keys only an older build wrote into a fast-assistance projection. The
#: archive reader accepts them so that ledger records stay readable as written;
#: the live reader refuses them, so none can enter a new reply or record.
RETIRED_FAST_ASSISTANCE_KEYS = frozenset({
    'fabric_knowledge_context_advisory', 'full_node_context_received_at',
    'full_node_context_origin', 'technique_knowledge'})


def read_fast_assistance(value):
    """Validate a shared-core result at a live boundary.

    Used where a new result is delivered: the local socket reply, M.I.O.'s
    entry service and the explainer's reading of an M.I.O. reply. A retired
    key, or a Full Node Context status other than `not_queried` or
    `unavailable`, refuses the whole result (ADR-0013). Records already in the
    ledger are read with `read_archived_fast_assistance` instead.
    """
    if type(value) is dict:
        if RETIRED_FAST_ASSISTANCE_KEYS & set(value):
            raise ValueError('invalid_fast_assistance')
        if ('full_node_context_status' in value
                and (type(value['full_node_context_status']) is not str
                     or value['full_node_context_status'] not in LIVE_FULL_NODE_CONTEXT_STATUSES)):
            raise ValueError('invalid_fast_assistance')
    return _read_fast_assistance(value)


def read_archived_fast_assistance(value):
    """Validate a fast-assistance projection read back from the ledger.

    An older build's record may carry the retired Full Node Context keys or a
    technique answer; they are accepted exactly as written so that the record,
    and with it the incident's explanation, stays readable (ADR-0013). Nothing
    downstream shows them: the explanation summary copies an allow-list.
    """
    return _read_fast_assistance(value)


def _read_fast_assistance(value):
    require = lambda ok: (_ for _ in ()).throw(ValueError('invalid_fast_assistance')) if not ok else None
    def bounded_text(item, cap):
        require(type(item) is str and 0 < len(item) <= cap)
        require(all(c.isprintable() or c in '\n\t' for c in item))
        item.encode('utf-8')
    required_keys = {
        'schema_version', 'trace_id', 'frame_id', 'generation_method', 'state',
        'dependency_outcome', 'observations', 'hypotheses', 'unknowns', 'next_checks',
        'knowledge', 'handoff', 'reasoning_trace'}
    # The full-node keys are still validated here for the archive reader: an
    # older build's record is accepted exactly as it was written (ADR-0013).
    # The live reader has already refused them before this point.
    optional_keys = {'fabric_knowledge_context_advisory', 'full_node_context_status',
                     'full_node_context_received_at', 'full_node_context_origin',
                     'technique_knowledge'}
    require(type(value) is dict and required_keys <= set(value)
            and set(value) <= required_keys | optional_keys)
    if 'technique_knowledge' in value:
        # Only an older build's explanation record carries a technique answer
        # (ADR-0013 removed its producer). It is accepted where it could have
        # been written and never shown; its reader was removed with it.
        require(value.get('full_node_context_status') == 'unavailable'
                and value.get('fabric_knowledge_context_advisory') is None
                and 'full_node_context_received_at' not in value
                and type(value['technique_knowledge']) is dict)
    if 'full_node_context_status' in value:
        require(type(value['full_node_context_status']) is str
                and value['full_node_context_status'] in {'not_queried', 'received', 'unavailable'})
    if 'full_node_context_origin' in value:
        # Written by explaind into its own record only (never by M.I.O.).
        require(type(value['full_node_context_origin']) is str
                and value['full_node_context_origin'] in {
                    'observation_rule_v1', 'observation_rule_v1_repeat', 'none'})
    if 'full_node_context_received_at' in value:
        # Written by locald's observation-origin request only, and only for a
        # received response: an ISO UTC instant, never a caller-supplied claim.
        stamp = value['full_node_context_received_at']
        require(value.get('full_node_context_status') == 'received'
                and type(stamp) is str and re.fullmatch(
                    r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{6})?Z',
                    stamp, flags=re.ASCII))
        datetime.fromisoformat(stamp.replace('Z', '+00:00'))
    require(value['schema_version'] == 'mio.assistance.v1')
    require(value['generation_method'] == 'static_reference')
    require(type(value['trace_id']) is str and re.fullmatch(r'mio-[0-9a-f]{16}-[0-9]{1,12}', value['trace_id']))
    require(type(value['frame_id']) is str and value['frame_id'] == value['trace_id'] + ':frame')
    require(type(value['state']) is str and value['state'] in MIO_ASSISTANCE_STATES)
    dependency = value['dependency_outcome']
    require(type(dependency) is dict and set(dependency) == {'knowledge', 'deception'})
    require(type(dependency['knowledge']) is str and dependency['knowledge'] in {'available', 'partial', 'absent', 'not_queried', 'timeout', 'expired', 'rejected', 'unavailable'})
    require(type(dependency['deception']) is str and dependency['deception'] in {'available', 'absent', 'timeout', 'rejected', 'unavailable'})
    require(type(value['observations']) is list and not value['observations'])
    for key, limit in (('unknowns', 24), ('next_checks', 8)):
        require(type(value[key]) is list and len(value[key]) <= limit)
        for text_value in value[key]:
            bounded_text(text_value, 480)
    hypotheses = value['hypotheses']
    require(type(hypotheses) is list and len(hypotheses) <= 4)
    for hypothesis in hypotheses:
        require(type(hypothesis) is dict)
        if hypothesis.get('kind') == 'static_alternative':
            require(set(hypothesis) == {'kind', 'verification', 'statement',
                    'supporting_evidence_refs', 'missing_evidence'})
            require(hypothesis['verification'] == 'unverified')
            bounded_text(hypothesis['statement'], 480)
            for key in ('supporting_evidence_refs', 'missing_evidence'):
                require(type(hypothesis[key]) is list and len(hypothesis[key]) <= 32)
                for item in hypothesis[key]:
                    bounded_text(item, 480)
        else:
            raise ValueError('invalid_fast_assistance')
    require(type(value['knowledge']) is list and len(value['knowledge']) <= 8)
    for item in value['knowledge']:
        require(type(item) is dict and set(item) == {
                'kind', 'source_kind', 'claim_status', 'technique_id', 'name', 'summary',
                'claim_id', 'bundle_digest', 'freshness', 'temporal_validity', 'generation',
                'as_of', 'expires_at', 'citation', 'trust_check', 'revocation_status', 'trust',
                'source_citation'} and item.get('kind') == 'knowledge_lite_advisory'
                and item.get('source_kind') == 'knowledge_lite'
                and item.get('claim_status') == 'reported_unverified'
                and item.get('citation') == item.get('claim_id')
                and type(item.get('freshness')) is str and item.get('freshness') in {'current', 'static'}
                and type(item.get('temporal_validity')) is str and item.get('temporal_validity') in {'current_at_lookup', 'static'}
                and item.get('trust_check') == 'verified'
                and type(item.get('revocation_status')) is str and item.get('revocation_status') in {'clear', 'unknown'}
                and item.get('expires_at') is None
                and type(item.get('source_citation')) is str
                and len(item['source_citation']) <= 160)
        bounded_text(item['source_citation'] or ' ', 160)
        read_knowledge_refs([{
            'technique_id': item.get('technique_id'), 'name': item.get('name'),
            'summary': item.get('summary'), 'claim_id': item.get('claim_id'),
            'bundle_digest': item.get('bundle_digest'), 'freshness': item.get('freshness'),
            'source_kind': 'knowledge_lite', 'generation': int(item.get('generation', '-1')),
            'trust_check': item.get('trust_check'), 'as_of': item.get('as_of'),
            'citation': 'adapter-validation',
        }])
        require(item['temporal_validity'] == ('current_at_lookup' if item['freshness'] == 'current' else 'static'))
        require(item['trust'] == ('unverified_advisory_only' if item['revocation_status'] == 'clear'
                                  else 'unverified_advisory_revocation_unknown'))
    if value['knowledge']:
        require(dependency['knowledge'] in {'available', 'partial'})
    if dependency['knowledge'] == 'not_queried':
        require(not value['knowledge'])
    handoff = value['handoff']
    if handoff is not None:
        require(type(handoff) is dict and set(handoff) == {
            'schema_version', 'trace_id', 'frame_id', 'frame_digest', 'reason', 'summary', 'current_defensive_state',
            'threat_level', 'counts', 'dependency_status', 'contradiction_markers', 'unknown_markers',
            'evidence_refs', 'current_action', 'model_contribution', 'limitations',
            'operator_guidance', 'playbook', 'model_proposed_hypotheses'})
        require(handoff['schema_version'] == 'mio.no_model_handoff.v2'
                and handoff['trace_id'] == value['trace_id'] and handoff['frame_id'] == value['frame_id'])
        require(type(handoff['frame_digest']) is str
                and re.fullmatch(r'[0-9a-f]{64}', handoff['frame_digest']) is not None)
        bounded_text(handoff['reason'], 64)
        bounded_text(handoff['summary'], 480)
        require(type(handoff['current_defensive_state']) is str and handoff['current_defensive_state'] in {'OBSERVE', 'NOTIFY', 'THROTTLE', 'REDIRECT', 'ISOLATE'})
        require(type(handoff['threat_level']) is str and handoff['threat_level'] in {'LOW', 'MEDIUM', 'HIGH', 'CRITICAL', 'UNKNOWN'})
        counts = handoff['counts']
        require(type(counts) is dict and set(counts) == {'actions', 'actors', 'contradictions',
                'evidence_refs', 'knowledge_refs', 'known_facts', 'unknowns'})
        require(all(type(n) is int and 0 <= n <= 1_000_000 for n in counts.values()))
        statuses = handoff['dependency_status']
        require(type(statuses) is dict and set(statuses) == {'knowledge', 'deception'}
                and all(type(s) is str and s in {'available', 'not_provided', 'unavailable', 'timeout', 'malformed'}
                        for s in statuses.values()))
        require(handoff['current_action'] is None and handoff['model_contribution'] == 'none')
        for key, cap in (('contradiction_markers', 8), ('unknown_markers', 16),
                         ('evidence_refs', 12), ('limitations', 8), ('operator_guidance', 4),
                         ('model_proposed_hypotheses', 6)):
            require(type(handoff[key]) is list and len(handoff[key]) <= cap)
            for item in handoff[key]:
                bounded_text(item, 512)
        playbook = handoff['playbook']
        require(type(playbook) is dict and set(playbook) == {
            'playbook_id', 'version', 'guidance_source', 'check_next', 'stop_conditions', 'claim_boundaries'})
        for key, cap in (('playbook_id', 96), ('version', 32), ('guidance_source', 32)):
            bounded_text(playbook[key], cap)
        for key, cap in (('check_next', 4), ('stop_conditions', 4), ('claim_boundaries', 4)):
            require(type(playbook[key]) is list and len(playbook[key]) <= cap)
            for item in playbook[key]:
                bounded_text(item, 512)
    trace = value['reasoning_trace']
    require(type(trace) is list and len(trace) <= 64)
    for event in trace:
        require(type(event) is dict and set(event) in ({'state', 'kind'}, {'state', 'kind', 'payload'}))
        bounded_text(event['state'], 64)
        bounded_text(event['kind'], 64)
        if 'payload' in event:
            payload = event['payload']
            require(type(payload) is dict and set(payload) == {'slots'}
                    and type(payload['slots']) is list and len(payload['slots']) <= 4)
            for slot in payload['slots']:
                require(type(slot) is dict and set(slot) == {
                    'hypothesis_id', 'alternative_id', 'proposed_role', 'verification'})
                bounded_text(slot['hypothesis_id'], 16)
                bounded_text(slot['alternative_id'], 64)
                require(type(slot['proposed_role']) is str and slot['proposed_role'] in {'hostile', 'benign', 'unresolved'}
                        and slot['verification'] == 'model_proposed_unverified')
    if 'fabric_knowledge_context_advisory' in value:
        advisory = value['fabric_knowledge_context_advisory']
        if advisory is not None:
            if 'full_node_context_status' in value:
                require(value['full_node_context_status'] == 'received')
            require(type(advisory) is dict and set(advisory) == {
                'kind', 'source_kind', 'schema_version', 'claim_status', 'authority', 'trust',
                'snapshot_state', 'generated_at', 'expires_at', 'facts', 'inferences',
                'unknowns', 'limitations'})
            require(advisory['kind'] == 'fabric_knowledge_context_response_advisory'
                    and advisory['source_kind'] == 'fabric_knowledge_context_response_v1'
                    and advisory['schema_version'] == 'knowledge-context-response/v1'
                    and advisory['claim_status'] == 'source_reported_unverified'
                    and advisory['authority'] == 'advisory_only'
                    and advisory['trust'] == 'unverified_advisory_only'
                    and advisory['snapshot_state'] in {'complete', 'partial', 'stale'})
            for key in ('generated_at', 'expires_at'):
                bounded_text(advisory[key], 40)
                require(re.fullmatch(
                    r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z',
                    advisory[key]) is not None)
            try:
                generated = datetime.fromisoformat(advisory['generated_at'].replace('Z', '+00:00'))
                expires = datetime.fromisoformat(advisory['expires_at'].replace('Z', '+00:00'))
            except ValueError:
                raise ValueError('invalid_fast_assistance') from None
            require(expires > generated)
            require(type(advisory['facts']) is list and len(advisory['facts']) <= 64)
            for item in advisory['facts']:
                require(type(item) is dict and set(item) == {
                    'claim_class', 'fact_id', 'subject', 'predicate', 'value', 'provenance_count'})
                require(item['claim_class'] == 'source_reported_fact')
                for key, cap in (('fact_id', 128), ('predicate', 64), ('value', 512)):
                    bounded_text(item[key], cap)
                subject = item['subject']
                require(type(subject) is dict and set(subject) == {'entity_type', 'value'})
                bounded_text(subject['entity_type'], 64)
                bounded_text(subject['value'], 256)
                require(type(item['provenance_count']) is int and 0 < item['provenance_count'] <= 8)
            require(type(advisory['inferences']) is list and len(advisory['inferences']) <= 32)
            for item in advisory['inferences']:
                require(type(item) is dict and set(item) == {
                    'claim_class', 'inference_id', 'subject', 'statement', 'basis_fact_ids'})
                require(item['claim_class'] == 'inference')
                bounded_text(item['inference_id'], 128)
                subject = item['subject']
                require(type(subject) is dict and set(subject) == {'entity_type', 'value'})
                bounded_text(subject['entity_type'], 64)
                bounded_text(subject['value'], 256)
                bounded_text(item['statement'], 512)
                require(type(item['basis_fact_ids']) is list
                        and 0 < len(item['basis_fact_ids']) <= 16)
                for fact_id in item['basis_fact_ids']:
                    bounded_text(fact_id, 128)
            for key in ('unknowns', 'limitations'):
                require(type(advisory[key]) is list and len(advisory[key]) <= 16)
                for text_value in advisory[key]:
                    bounded_text(text_value, 512)
    require(len(json.dumps(value, ensure_ascii=False).encode('utf-8')) <= DELIVERED_MAX_BYTES // 2)
    return value


def read_reference(document):
    """A reference is deterministic trusted guidance, never an advisory answer."""
    if type(document) is not dict or set(document) != {'banner', 'fields', *MACHINE_FIELDS}:
        raise ValueError('invalid_local_reference')
    try:
        body = read_delivered({**{k: v for k, v in document.items() if k != 'banner'},
                               'advice': document['banner']})
    except (KeyError, TypeError, UnicodeError) as error:
        raise ValueError('invalid_local_reference') from error
    if (body['provenance']['source'] != 'keyword'
            or body['provenance']['model_id'] != 'deterministic'
            or body['explanation_source'] != 'trusted'):
        raise ValueError('invalid_local_reference')
    return {'banner': body.pop('advice'), **body}

"""Read-only report comparison with content-bound exports."""
import json
import re
import secrets

from fastapi import APIRouter, HTTPException
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, StrictStr

from .. import db, report_comparison as service

router = APIRouter()


class CompareBody(BaseModel):
    model_config = ConfigDict(extra='forbid')
    a_id: StrictStr
    b_id: StrictStr


class ExportBody(CompareBody):
    digest: StrictStr
    format: StrictStr


def _load(id):
    if not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', id):
        raise HTTPException(400, '报告 ID 无效')
    row = db.query_one('SELECT reports.*, captures.name AS capture_name FROM reports LEFT JOIN captures ON captures.id=reports.capture_id WHERE reports.id=?', (id,))
    if row is None:
        raise HTTPException(404, '报告不存在或已删除，请重新选择。')
    r = db.row_to_dict(row)
    try:
        r['findings'] = json.loads(r['findings'])
    except (TypeError, ValueError):
        raise HTTPException(400, '数据不可用：报告 findings 损坏，不能视为未命中。')
    try:
        r['coverage'] = json.loads(r.get('coverage') or 'null')
    except (TypeError, ValueError):
        r['coverage'] = None
    return r


def _compare(body):
    if body.a_id == body.b_id:
        raise HTTPException(400, '请选择两个不同报告。')
    try:
        return service.compare(_load(body.a_id), _load(body.b_id))
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@router.post('/comparisons')
def compare_reports(body: CompareBody):
    result = _compare(body)
    return {**result, 'digest': service.digest(result), 'text_lines': service.text_lines(result)}


@router.post('/comparisons/export')
def export_comparison(body: ExportBody):
    if not re.fullmatch(r'[0-9a-f]{64}', body.digest):
        raise HTTPException(400, '对比摘要无效，请重新比较。')
    if body.format not in ('html', 'md'):
        raise HTTPException(400, 'format 仅支持 html 或 md')
    result = _compare(body)
    if not secrets.compare_digest(service.digest(result), body.digest):
        raise HTTPException(409, '报告内容已变化，请重新比较并检查结果后导出。')
    return Response(service.render(result, body.format), media_type='text/html' if body.format == 'html' else 'text/plain',
                    headers={'Cache-Control': 'no-store', 'Content-Disposition': f'attachment; filename="pcapcheck-comparison.{body.format}"'})

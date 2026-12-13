"""POST-body-only diagnostic preview/export, under the app's local guards."""
from fastapi import APIRouter
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, Field, StrictBool

from ..diagnostic_bundle import BundleError, BundleService

service = BundleService()
_HEADERS = {'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'}
_MESSAGES = {
    'preview_expired': '预览已过期或失效，请重新生成预览。',
    'preview_digest_mismatch': '预览摘要不符，预览已失效，请重新生成预览。',
    'preview_capacity_reached': '诊断预览缓存已满，请稍后重试（预览最多保留 10 分钟）。',
    'bundle_too_large': '诊断包超过大小限制，请取消包含日志后重新生成预览。',
    'invalid_options': '诊断选项无效，请重新选择并生成预览。',
    'bundle_generation_failed': '无法生成诊断包，请重试并重新生成预览。',
}


def _error(status, code):
    return JSONResponse({'detail': _MESSAGES[code], 'code': code}, status_code=status, headers=_HEADERS)


class _NoStoreRoute(APIRoute):
    def get_route_handler(self):
        handler = super().get_route_handler()

        async def no_store(request):
            try:
                response = await handler(request)
            except RequestValidationError as error:
                response = await request_validation_exception_handler(request, error)
            response.headers.update(_HEADERS)
            return response
        return no_store


router = APIRouter(route_class=_NoStoreRoute)


class PreviewBody(BaseModel):
    model_config = ConfigDict(extra='forbid')
    include_logs: StrictBool = False


class ExportBody(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    token: str = Field(min_length=1, max_length=128, pattern=r'^[A-Za-z0-9_-]+$')
    digest: str = Field(pattern=r'^[0-9a-f]{64}$', min_length=64, max_length=64)


@router.post('/diagnostics/bundle/preview')
def preview_bundle(body: PreviewBody):
    try:
        return JSONResponse(service.preview(body.include_logs), headers=_HEADERS)
    except BundleError as error:
        return _error(error.status, error.code)
    except Exception:
        return _error(500, 'bundle_generation_failed')


@router.post('/diagnostics/bundle/export')
def export_bundle(body: ExportBody):
    try:
        return Response(service.export(body.token, body.digest), media_type='application/zip',
                        headers={**_HEADERS, 'Content-Disposition': 'attachment; filename="diagnostic-bundle.zip"'})
    except BundleError as error:
        return _error(error.status, error.code)

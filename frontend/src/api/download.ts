import { ApiError } from './client';

/** Fetch first, save only if the caller still displays this exact preview. */
export async function fetchExport(path: string, body: unknown): Promise<Blob> {
  let response: Response;
  try {
    response = await fetch(path, {method: 'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)});
  } catch { throw new ApiError('无法连接后端，请确认服务运行后重试。', 0); }
  if (!response.ok) {
    const data = await response.json().catch(() => ({})) as { detail?: unknown };
    throw new ApiError(typeof data.detail === 'string' ? data.detail : `导出失败（${response.status}），请重新预览后重试。`, response.status);
  }
  const blob = await response.blob();
  if (!blob.size) throw new Error('导出结果为空，请重新预览后重试。');
  return blob;
}

export function saveBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a'); a.href=url; a.download=filename;
  document.body.appendChild(a);
  try { a.click(); } finally { a.remove(); window.setTimeout(() => URL.revokeObjectURL(url), 1000); }
}

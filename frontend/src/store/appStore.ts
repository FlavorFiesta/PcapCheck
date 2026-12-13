// 全局应用状态:捕获列表、当前捕获、后端连通状态
import { create } from 'zustand';
import { api } from '../api/endpoints';
import { toastApiError } from '../components/toast';
import type { CaptureMeta } from '../api/types';

interface AppState {
  captures: CaptureMeta[];
  capturesLoaded: boolean;
  currentId: string | null;
  meta: CaptureMeta | null;
  metaLoading: boolean;
  metaError: string | null;
  /** 最近一次请求是否连通后端(false 表示后端不可达) */
  backendOk: boolean;
  loadCaptures: () => Promise<void>;
  setCurrent: (id: string | null) => void;
  refreshMeta: (id?: string) => Promise<CaptureMeta | null>;
}

let metaRequest = 0;
let listRequest = 0;

export const useApp = create<AppState>()((set, get) => ({
  captures: [],
  capturesLoaded: false,
  currentId: null,
  meta: null,
  metaLoading: false,
  metaError: null,
  backendOk: true,

  loadCaptures: async () => {
    const request = ++listRequest;
    try {
      const list = await api.listCaptures();
      if (request !== listRequest) return;
      set({ captures: list, capturesLoaded: true, backendOk: true });
    } catch (e) {
      if (request !== listRequest) return;
      set({ capturesLoaded: true, backendOk: false });
      toastApiError(e, '捕获列表加载失败');
    }
  },

  setCurrent: (id) => {
    metaRequest++;
    set({ currentId: id, meta: null, metaLoading: false, metaError: null });
    if (id) void get().refreshMeta(id);
  },

  refreshMeta: async (id) => {
    const cid = id ?? get().currentId;
    if (!cid || cid !== get().currentId || get().metaLoading) return null;
    const request = ++metaRequest;
    set({ metaLoading: true, metaError: null });
    try {
      const m = await api.getCapture(cid);
      if (request !== metaRequest || get().currentId !== cid) return null;
      set(state => ({
        meta: m, metaLoading: false, backendOk: true,
        captures: m && state.captures.some(c => c.id === cid && c.status !== m.status)
          ? state.captures.map(c => c.id === cid ? m : c) : state.captures,
      }));
      return m;
    } catch (e) {
      if (request !== metaRequest || get().currentId !== cid) return null;
      set({ metaLoading: false, metaError: e instanceof Error ? e.message : String(e) });
      return null;
    }
  },
}));

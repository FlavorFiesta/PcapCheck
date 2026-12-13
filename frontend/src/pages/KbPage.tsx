// 知识库页:文章列表 + Markdown 渲染(marked),支持按症状、正文或规则号搜索
import { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { marked } from 'marked';
import { api } from '../api/endpoints';
import type { KbArticle } from '../api/types';


function renderArticle(content: string) {
  const renderer = new marked.Renderer();
  renderer.html = ({ text }) => text.replaceAll('&', '&amp;').replaceAll('<', '&lt;');
  renderer.image = () => '';
  const link = renderer.link.bind(renderer);
  renderer.link = token => /^https?:\/\//i.test(token.href) ? link(token) : renderer.parser.parseInline(token.tokens);
  return marked.parse(stripFrontmatter(content), { async: false, renderer });
}

function stripFrontmatter(md: string): string {
  return md.replace(/^---\r?\n[\s\S]*?\r?\n---\r?\n/, '');
}

function articleId(a: KbArticle): string {
  return a.id ?? a.path ?? a.file ?? a.name ?? a.title;
}

export default function KbPage() {
  const [params, setParams] = useSearchParams();
  const ruleParam = params.get('q') ?? params.get('rule_id') ?? '';
  const articleParam = params.get('article_id') ?? '';
  const [ruleInput, setRuleInput] = useState(ruleParam);
  const [articles, setArticles] = useState<KbArticle[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [current, setCurrent] = useState<KbArticle | null>(null);
  const [bodyError, setBodyError] = useState('');
  const [loadingContent, setLoadingContent] = useState(false);

  useEffect(() => {
    setRuleInput(ruleParam);
  }, [ruleParam]);

  useEffect(() => {
    let alive = true;
    setArticles(null);
    setCurrent(null);
    setBodyError('');
    setError(null);
    api
      .kbArticles(ruleParam || undefined)
      .then((a) => {
        if (!alive) return;
        setArticles(a);
      })
      .catch((e: unknown) => alive && setError(e instanceof Error ? e.message : String(e)));
    return () => {
      alive = false;
    };
  }, [ruleParam]);

  const selected = articleParam || (articles?.length ? articleId(articles[0]) : '');

  useEffect(() => {
    let alive = true;
    setBodyError('');
    setCurrent(null);
    setLoadingContent(Boolean(selected));
    if (!selected) return;
    api.kbArticleById(selected).then(article => {
      if (!alive) return;
      if (article) setCurrent(article);
      else setBodyError('找不到文章，请重新选择。');
    }).catch(() => {
      if (alive) setBodyError('文章加载失败，请检查知识库目录。');
    }).finally(() => {
      if (alive) setLoadingContent(false);
    });
    return () => { alive = false; };
  }, [selected, ruleParam]);

  const search = () => setParams(ruleInput.trim() ? { q: ruleInput.trim() } : {});

  return (
    <div className="kb-layout">
      <div className="kb-list">
        <div className="kb-list-head">
          <input
            aria-label="知识库搜索" placeholder="症状、正文或规则号，如 R01"
            value={ruleInput}
            onChange={(e) => setRuleInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && !e.nativeEvent.isComposing) search();
            }}
          />
          <button className="btn small" onClick={search}>
            搜索
          </button>
          {ruleParam && (
            <button className="btn small" onClick={() => setParams({})}>
              清除
            </button>
          )}
        </div>
        {error ? (
          <div className="err-text" style={{ padding: 10 }}>
            {error}
          </div>
        ) : !articles ? (
          <div className="dim" style={{ padding: 10 }}>
            加载中…
          </div>
        ) : articles.length === 0 ? (
          <div className="dim" style={{ padding: 10 }}>
            没有匹配的文章。
          </div>
        ) : (
          articles.map((a, i) => (
            <button
              key={articleId(a) + i}
              className={`kb-item${current && articleId(current) === articleId(a) ? ' active' : ''}`}
              onClick={() => setParams({ ...(ruleParam ? { q: ruleParam } : {}), article_id: articleId(a) })}
            >
              <div className="kb-title">{a.title}</div>
              <div className="kb-meta">
                <span>{a.kind === 'topic' ? '人工排查专题' : '规则说明'}</span>
                {a.pending_review && <span>待人工审核</span>}
                {(a.rule_ids ?? []).map((r) => (
                  <span key={r} className="rule-chip mono">
                    {r.split('_')[0]}
                  </span>
                ))}
                {a.severity ? <span className="dim">{a.severity}</span> : null}
              </div>
            </button>
          ))
        )}
      </div>
      <div className="kb-content">
        {loadingContent ? (
          <div className="dim">加载中…</div>
        ) : bodyError ? (
          <div className="err-text">{bodyError}</div>
        ) : current ? (
          <>
            <h2 className="kb-article-title">{current.title}</h2>
            <div className="article" dangerouslySetInnerHTML={{ __html: renderArticle(current.content ?? '') }} />
          </>
        ) : (
          <div className="dim">从左侧选择一篇文章</div>
        )}
      </div>
    </div>
  );
}

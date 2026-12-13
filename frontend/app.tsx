import { useEffect, useState, Fragment } from "react";
import { createRoot } from "react-dom/client";
import {
  Fingerprint,
  LayoutDashboard,
  ShieldCheck,
  ChevronRight,
  Search,
  Network,
  History,
  Layers,
  Files,
  ListChecks,
  FileDown,
  Copy,
  Check,
  GitBranch,
  Menu,
  Aperture,
  ArrowRight,
  Clock,
  Link2,
  AlertTriangle,
} from "lucide-react";

type Item = {
  id: string;
  file: number;
  domain: string;
  kind: string;
  value: string;
  status: string;
  rank: number;
  path: string[];
  method: string;
  location: string;
  timestamp: string;
  original_time: string;
  entities: string[];
};
type Group = { kinds: Record<string, number>; count: number; rank: number };
type FileRecord = {
  id: number;
  path: string;
  sha256: string;
  sha512: string;
  size: number;
  state: string;
  engines: string[];
  gaps: string[];
};
type Link = { entity: string; artifacts: string[]; status: string };
type Lead = {
  classification: string;
  technique: string;
  basis: string;
  alternative: string;
  artifacts: string[];
};
type Summary = {
  case: { source: string; examiner: string; mode: string; profile: string };
  generated: string;
  groups: Record<string, Group>;
  total: number;
  events: number;
  files: FileRecord[];
  relationships: Link[];
  leads: Lead[];
  audit: { time: string; action: string; hash: string }[];
  tools: Record<string, string>;
};
type Route = { section: string; query?: string; id?: string; page?: number };
const overview = "Key findings";
const basename = (s: string) => s.split("/").pop();
const navigate = (section: string, query = "", id = "", page = 0) => {
  location.hash = encodeURIComponent(
    JSON.stringify({ section, query, id, page }),
  );
};
function route(): Route {
  try {
    return JSON.parse(decodeURIComponent(location.hash.slice(1)));
  } catch {
    return { section: overview };
  }
}
async function api(path: string, body?: object) {
  const response = await fetch(
    "/api/" + path,
    body
      ? {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        }
      : {},
  );
  if (!response.ok)
    throw Error((await response.json()).detail || "Request failed");
  return response.json();
}
const formatTime = (s: string) => s.slice(0, 19).replace("T", " ") + " UTC";
function App() {
  const [s, set] = useState<Summary>();
  const [error, fail] = useState("");
  const [r, go] = useState(route);
  const [open, toggle] = useState(false);
  const [rows, show] = useState<Item[]>([]);
  const [count, total] = useState(0);
  const [selected, select] = useState<Item>();
  const [q, input] = useState("");
  const [copied, copy] = useState(false);
  const { section, query = "", id = "", page = 0 } = r;
  const special = [
    "Coverage",
    "Custody",
    "Relationships",
    "Assessment",
    "Reports",
  ].includes(section);
  useEffect(() => {
    api("case")
      .then(set)
      .catch((e) => fail(e.message));
    const change = () => {
      go(route());
      toggle(false);
      window.scrollTo(0, 0);
    };
    window.addEventListener("hashchange", change);
    return () => window.removeEventListener("hashchange", change);
  }, []);
  useEffect(() => {
    let active = true;
    if (!s) return;
    input(query);
    fail("");
    copy(false);
    if (!special) {
      const expression = /\?$/.test(query)
        ? query
        : [
            s.groups[section]
              ? 'domain:"' + section + '"'
              : section === "Timeline"
                ? "timeline:true"
                : "",
            query,
          ]
            .join(" ")
            .trim();
      api("query", { expression, offset: page * 50, limit: 50 })
        .then(async (data) => {
          const item = id ? await api("artifacts/" + id) : data.citations[0];
          if (active) {
            show(data.citations);
            total(data.count);
            select(item);
          }
        })
        .catch((e) => {
          if (active) {
            show([]);
            select(undefined);
            fail(e.message);
          }
        });
    }
    return () => {
      active = false;
    };
  }, [s, r]);
  if (!s) return <main>{error || "Opening verified snapshot…"}</main>;
  const a = selected;
  const jump = (key: string) => navigate(overview, "id:" + key, key);
  const citations = (ids: string[]) => (
    <div className="chips">
      {ids.map((key) => (
        <button key={key} onClick={() => jump(key)}>
          {key.slice(0, 10)} <ArrowRight size={13} />
        </button>
      ))}
    </div>
  );
  const nav = (name: string, icon: React.ReactNode, n?: number, rank = 0) => (
    <button
      key={name}
      onClick={() => navigate(name)}
      className={section === name ? "active" : ""}
    >
      {icon}
      {name}
      {rank > 1 && <i className="dot" />}
      <span>{n}</span>
    </button>
  );
  const gaps = s.files.flatMap((f) => f.gaps).length;
  return (
    <div className="shell">
      <aside className={open ? "visible" : ""}>
        <div className="brand">
          <Fingerprint size={28} /> YForensics
        </div>
        <div className="case">
          <small>ACTIVE CASE</small>
          <strong>{basename(s.case.source)}</strong>
          <span>
            {s.case.mode.toUpperCase()} / {s.case.profile} scan
          </span>
        </div>
        <nav>
          {nav(overview, <LayoutDashboard />, s.total)}
          {nav("Timeline", <History />, s.events)}
          {nav("Relationships", <Network />, s.relationships.length)}
          {nav("Assessment", <GitBranch />, s.leads.length)}
          <small>EVIDENCE DOMAINS</small>
          {Object.entries(s.groups)
            .sort(([a], [b]) => a.localeCompare(b))
            .map(([d, g]) => (
              <Fragment key={d}>
                {nav(
                  d,
                  d === "Files" ? <Files /> : <Layers />,
                  g.count,
                  g.rank,
                )}
                {section === d && (
                  <div className="branch">
                    {Object.entries(g.kinds).map(([k, n]) => (
                      <button
                        key={k}
                        onClick={() => navigate(d, 'type:"' + k + '"')}
                      >
                        {k}
                        <span>{n}</span>
                      </button>
                    ))}
                  </div>
                )}
              </Fragment>
            ))}
          <small>CASE RECORD</small>
          {nav("Coverage", <ListChecks />, gaps)}
          {nav("Custody", <ShieldCheck />)}
          {nav("Reports", <FileDown />)}
        </nav>
      </aside>
      <div className="workspace">
        <header>
          <button
            aria-label="Navigation"
            className="mobile"
            onClick={() => toggle(!open)}
          >
            <Menu />
          </button>
          <button onClick={() => navigate(overview)}>Case review</button>
          <ChevronRight size={15} />
          {section}
          <span className="verified">
            <ShieldCheck size={16} /> Verified snapshot
          </span>
        </header>
        <main>
          <div className="heading">
            <div>
              <small>{formatTime(s.generated)}</small>
              <h1>{section}</h1>
            </div>
            <button className="primary" onClick={() => navigate("Reports")}>
              <FileDown size={16} /> Export report
            </button>
          </div>
          {section === overview && (
            <div className="stats">
              {[
                [s.total, "Observations", overview, <Aperture />],
                [s.events, "Timed observations", "Timeline", <Clock />],
                [
                  s.relationships.length,
                  "Shared identifiers",
                  "Relationships",
                  <Link2 />,
                ],
                [gaps, "Coverage notes", "Coverage", <AlertTriangle />],
              ].map(([n, title, d, icon], i) => (
                <button key={i} onClick={() => navigate(String(d))}>
                  {icon}
                  <strong>{n}</strong>
                  {title}
                </button>
              ))}
            </div>
          )}
          {error && <p role="alert">{error}</p>}
          {!special && (
            <>
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  navigate(section, q);
                }}
              >
                <Search size={18} />
                <input
                  aria-label="Query"
                  placeholder="Search or filter, e.g. type:DNS file:1"
                  value={q}
                  onChange={(e) => input(e.target.value)}
                />
                <select
                  aria-label="Question templates"
                  value=""
                  onChange={(e) => navigate(section, e.target.value)}
                >
                  <option disabled value="">
                    Questions
                  </option>
                  {[
                    "What files were transferred?",
                    "Which addresses appear?",
                    "What DNS names appear?",
                    "When did events occur?",
                    "Which sites were visited?",
                  ].map((x) => (
                    <option key={x}>{x}</option>
                  ))}
                </select>
                <button>Search</button>
              </form>
              <div className="review">
                <article>
                  <div className="bar">
                    {count} observations{" "}
                    <span>
                      {section === "Timeline" ? "UTC order" : "Priority order"}
                    </span>
                  </div>
                  {!rows.length && (
                    <p>
                      Insufficient evidence. Check coverage or adjust the query.
                    </p>
                  )}
                  {rows.map((row) => (
                    <button
                      key={row.id}
                      className={"row " + (row.id === a?.id ? "chosen" : "")}
                      onClick={() => navigate(section, query, row.id, page)}
                    >
                      <i className={"dot r" + row.rank} />
                      <div>
                        <small>
                          {row.domain} / {row.kind}
                        </small>
                        <strong>{row.value}</strong>
                        <span>
                          {section === "Timeline"
                            ? formatTime(row.timestamp)
                            : "File " +
                              row.file +
                              " · " +
                              (row.path.at(-1) || row.location)}
                        </span>
                      </div>
                      <ChevronRight size={15} />
                    </button>
                  ))}
                  {count > 50 && (
                    <div className="bar">
                      <button
                        disabled={!page}
                        onClick={() => navigate(section, query, "", page - 1)}
                      >
                        Previous
                      </button>
                      {page + 1} / {Math.ceil(count / 50)}
                      <button
                        disabled={(page + 1) * 50 >= count}
                        onClick={() => navigate(section, query, "", page + 1)}
                      >
                        Next
                      </button>
                    </div>
                  )}
                </article>
                {a && (
                  <article className="detail">
                    <div className="bar">
                      Observation detail
                      <span className="status">{a.status}</span>
                    </div>
                    <section>
                      <button
                        className="link"
                        onClick={() => navigate(a.domain, "", a.id)}
                      >
                        {a.domain}
                        <ChevronRight size={12} />
                        {a.kind}
                      </button>
                      <h2>{a.value}</h2>
                      <dl>
                        {Object.entries({
                          Source: "#" + a.file + " " + s.files[a.file - 1].path,
                          "Extraction path": a.path.join(" → "),
                          Location: a.location,
                          Method: a.method,
                          "Time (UTC)": a.timestamp,
                          "Source time": a.original_time,
                          Citation: a.id,
                        }).map(
                          ([k, v]) =>
                            v && (
                              <Fragment key={k}>
                                <dt>{k}</dt>
                                <dd>{v}</dd>
                              </Fragment>
                            ),
                        )}
                      </dl>
                      <button
                        className="secondary"
                        onClick={async () => {
                          try {
                            await navigator.clipboard.writeText(a.id);
                            copy(true);
                          } catch {
                            fail("Select the citation to copy it manually.");
                          }
                        }}
                      >
                        {copied ? <Check /> : <Copy />}
                        {copied ? "Copied" : "Copy citation"}
                      </button>
                      {s.relationships
                        .filter((l) => l.artifacts.includes(a.id))
                        .map((l) => (
                          <div key={l.entity}>
                            <h3>Shared identifier · {l.entity}</h3>
                            {citations(l.artifacts.filter((k) => k !== a.id))}
                          </div>
                        ))}
                    </section>
                  </article>
                )}
              </div>
            </>
          )}
          {section === "Coverage" &&
            s.files.map((f) => (
              <article key={f.id}>
                <section>
                  <small>
                    FILE {f.id} / {f.state}
                  </small>
                  <h2>{f.path}</h2>
                  <p>
                    {f.size.toLocaleString()} bytes · {f.engines.join(", ")}
                  </p>
                  <code>{f.sha256}</code>
                  {f.gaps.map((g) => (
                    <p key={g}>{g}</p>
                  ))}
                </section>
              </article>
            ))}
          {section === "Custody" && (
            <article>
              <section>
                <h2>Examiner · {s.case.examiner}</h2>
                {s.audit.map((e) => (
                  <p key={e.hash}>
                    {formatTime(e.time)} · <b>{e.action}</b>
                    <br />
                    <code>{e.hash}</code>
                  </p>
                ))}
                <h2>Tool versions</h2>
                {Object.entries(s.tools).map(([k, v]) => (
                  <p key={k}>
                    {k} · {v}
                  </p>
                ))}
              </section>
            </article>
          )}
          {section === "Relationships" && (
            <>
              <p>
                Exact shared identifiers support weak correlations. They do not
                prove identity or causation.
              </p>
              {s.relationships.map((l) => (
                <article key={l.entity}>
                  <section>
                    <h2>{l.entity}</h2>
                    {citations(l.artifacts)}
                  </section>
                </article>
              ))}
            </>
          )}
          {section === "Assessment" && (
            <>
              {!s.leads.length && (
                <p>Insufficient evidence for a classification.</p>
              )}
              {s.leads.map((l, i) => (
                <article key={i}>
                  <section>
                    <small>INFERRED · ATT&CK {l.technique} · SUSPECTED</small>
                    <h2>{l.classification}</h2>
                    <p>{l.basis}</p>
                    <p>Alternative explanation · {l.alternative}</p>
                    {citations(l.artifacts)}
                  </section>
                </article>
              ))}
            </>
          )}
          {section === "Reports" && (
            <article>
              <section>
                <h2>Complete Analysis Report</h2>
                <p>
                  Includes case metadata, evidence paths and identifiers. Store
                  exports securely.
                </p>
                {["pdf", "html", "md", "json"].map((fmt) => (
                  <a className="secondary" key={fmt} href={"/reports/" + fmt}>
                    <FileDown />
                    {fmt.toUpperCase()}
                  </a>
                ))}
              </section>
            </article>
          )}
        </main>
      </div>
    </div>
  );
}
createRoot(document.getElementById("root")!).render(<App />);

// Example task tree: a task, its artifacts, the jobs of each artifact, and the
// guest plugins a detonation job runs in its machine.
// Nesting is the structure: a TaskJob inside its TaskArtifact, a TaskArtifact inside
// the TaskJob that produced it, a TaskPlugin inside its detonation TaskJob.
//
// layout="horizontal" puts files in the first column, their jobs in the second and
// guest plugins in the third. It needs 560px and falls back to the vertical tree
// below that. Its connectors assume a job that produces files is the last job of
// its artifact, and that a file is its producer's first child.
//
// Styles live under `.tt-` in /custom.css.

export const TaskTree = ({ label, layout, children }) => (
  <div className="tt not-prose" role="group" aria-label={label}>
    <div className={layout === "horizontal" ? "tt-tree tt-tree--h" : "tt-tree"}>
      <div className="tt-chip tt-chip--task">
        <Icon icon="list-tree" size={14} />
        <span className="tt-name">{label}</span>
      </div>
      <div className="tt-list" role="list">
        {children}
      </div>
    </div>
  </div>
);

export const TaskArtifact = ({ name, type, icon = "file", children }) => (
  <div className="tt-node tt-node--artifact" role="listitem">
    <div className="tt-chip tt-chip--artifact" title={type}>
      <Icon icon={icon} size={14} />
      <span className="tt-name">{name}</span>
    </div>
    {children && (
      <div className="tt-list" role="list">
        {children}
      </div>
    )}
  </div>
);

export const TaskJob = ({ name, kind, children }) => (
  <div className="tt-node tt-node--job" role="listitem">
    {kind === "detonation" ? (
      <div className="tt-chip tt-chip--machine" title="detonation job">
        <Icon icon="monitor" size={14} />
        <span className="tt-name">{name}</span>
        <span className="tt-tag">VM</span>
      </div>
    ) : (
      <div className="tt-chip tt-chip--plugin" title={`${kind} job`}>
        <Icon icon="puzzle" size={14} />
        <span className="tt-name">{name}</span>
      </div>
    )}
    {children && (
      <div className="tt-list" role="list">
        {children}
      </div>
    )}
  </div>
);

export const TaskPlugin = ({ name }) => (
  <div className="tt-node tt-node--guest" role="listitem">
    <div className="tt-chip tt-chip--plugin" title="guest plugin">
      <Icon icon="puzzle" size={14} />
      <span className="tt-name">{name}</span>
    </div>
  </div>
);

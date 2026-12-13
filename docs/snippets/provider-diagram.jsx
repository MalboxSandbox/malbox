// The provider system, in the chips of the task tree (snippets/task-tree.jsx).
// One row joins the provider registry, the provider and the machine. The daemon
// sits above the registry it selects from, the provisioner above the machine it
// prepares, and the provider's capabilities hang below the provider.
// The layout is a fixed three-column grid; styles live under `.pv-` in /custom.css.

export const ProviderDiagram = () => {
  const capabilities = [
    { name: "Allocate", need: "required" },
    { name: "Snapshot", need: "optional" },
    { name: "More capabilities", need: "optional", more: true },
  ];

  return (
    <div
      className="tt pv not-prose"
      role="group"
      aria-label="The daemon selects a provider from the provider registry. A provider is made of capabilities: Allocate is required, Snapshot and the others are optional. The provider creates the machine, and a provisioner prepares it."
    >
      <div className="pv-grid">
        <div className="tt-chip tt-chip--task pv-daemon">
          <Icon icon="server" size={14} />
          <span className="tt-name">Daemon</span>
        </div>

        <div className="tt-chip tt-chip--artifact pv-registry">
          <Icon icon="boxes" size={14} />
          <span className="tt-name">Provider registry</span>
        </div>

        <div className="pv-provider">
          <div className="pv-head">
            <Icon icon="plug" size={14} />
            <span className="tt-name">Provider</span>
          </div>
          <div className="pv-caps">
            <div className="pv-caps-title">Capabilities</div>
            {capabilities.map(({ name, need, more }) => (
              <div key={name} className={more ? "pv-cap pv-cap--more" : `pv-cap pv-cap--${need}`}>
                <span className="tt-name">{name}</span>
                <span className="tt-tag">{need}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="tt-chip tt-chip--machine pv-machine">
          <Icon icon="monitor" size={14} />
          <span className="tt-name">Machine</span>
        </div>

        <a className="tt-chip tt-chip--plugin pv-provisioner" href="/machines/provisioning" title="Provisioning">
          <Icon icon="wrench" size={14} />
          <span className="tt-name">Provisioner</span>
          <span className="pv-go">
            <Icon icon="arrow-up-right" size={12} />
          </span>
        </a>
      </div>
    </div>
  );
};

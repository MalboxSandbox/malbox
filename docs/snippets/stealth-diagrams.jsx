// Diagrams of the stealth page, drawn by hand in the style of the task flow
// (snippets/task-flow.jsx): the two scopes of a guest profile, how a guest
// agent binary is built and configured, and the guest during a detonation.
// Each diagram is self-contained, as snippets need. Each is 600 wide; the spine runs down x = 300. Styles live under
// `.tf-` in /custom.css. Every diagram has its own arrow marker ids, so each
// can be used once per page.

export const ProfileScopesDiagram = () => {
  const box = (x, y, w, label, kind = "tf-box") => (
    <g key={label}>
      <rect className={kind} x={x} y={y} width={w} height={30} rx={8} />
      <text className="tf-text" x={x + w / 2} y={y + 15}>
        {label}
      </text>
    </g>
  );

  // A label centred on a line at (cx, cy), on its own background.
  const label = (cx, cy, text) => (
    <foreignObject x={cx - 90} y={cy - 9} width={180} height={18}>
      <div className="tf-edge">
        <span>{text}</span>
      </div>
    </foreignObject>
  );

  const group = (x, y, w, h, title, machine) => (
    <g>
      <rect className={machine ? "tf-group tf-group--machine" : "tf-group"} x={x} y={y} width={w} height={h} rx={12} />
      <text className="tf-title" x={x + 14} y={y + 17}>
        {title}
      </text>
    </g>
  );

  const markers = (id) => (
    <defs>
      <marker id={id} viewBox="0 0 8 8" refX="7.5" refY="4" markerWidth="7" markerHeight="7" orient="auto">
        <path className="tf-head" d="M0.5,0.5L7.5,4L0.5,7.5Z" />
      </marker>
      <marker id={`${id}-start`} viewBox="0 0 8 8" refX="0.5" refY="4" markerWidth="7" markerHeight="7" orient="auto">
        <path className="tf-head" d="M7.5,0.5L0.5,4L7.5,7.5Z" />
      </marker>
    </defs>
  );

  const arrows = (id) => ({
    arrow: (d, dashed) => (
      <path className={dashed ? "tf-line tf-line--dashed" : "tf-line"} d={d} markerEnd={`url(#${id})`} />
    ),
    twoWay: (d) => <path className="tf-line" d={d} markerStart={`url(#${id}-start)`} markerEnd={`url(#${id})`} />,
  });

  const { arrow } = arrows("sp-arrow");
  return (
    <div className="tf not-prose">
      <svg
        viewBox="0 0 600 296"
        role="img"
        aria-label="At initial provisioning, a guest profile template is resolved into a snapshot instance: the account, directories, ports, plugin files and their scheduled tasks or startup scripts, and the TLS name. Later provisioning steps inherit that instance from the starting snapshot. Each detonation resolves detonation names from it: the sample's folder and name, and creator helper staging paths."
      >
        {markers("sp-arrow")}
        <g transform="translate(0.5 0.5)">
          {box(220, 4, 160, "Guest profile template", "tf-task")}
          {arrow("M300,34V77")}
          {label(300, 56, "at initial provisioning")}

          {group(6, 78, 588, 84, "Snapshot instance")}
          {box(17, 116, 80, "Account")}
          {box(119, 116, 100, "Directories")}
          {box(241, 116, 64, "Ports")}
          {box(327, 116, 144, "Plugin files, tasks")}
          {box(493, 116, 90, "TLS name")}

          {arrow("M300,162V205")}
          {label(300, 184, "each detonation")}

          {group(6, 206, 588, 84, "Detonation names")}
          {box(125, 244, 170, "Sample folder, name")}
          {box(335, 244, 140, "Helper staging")}
        </g>
      </svg>
    </div>
  );
};

export const AgentBuildDiagram = () => {
  const box = (x, y, w, label, kind = "tf-box") => (
    <g key={label}>
      <rect className={kind} x={x} y={y} width={w} height={30} rx={8} />
      <text className="tf-text" x={x + w / 2} y={y + 15}>
        {label}
      </text>
    </g>
  );

  // A label centred on a line at (cx, cy), on its own background.
  const label = (cx, cy, text) => (
    <foreignObject x={cx - 90} y={cy - 9} width={180} height={18}>
      <div className="tf-edge">
        <span>{text}</span>
      </div>
    </foreignObject>
  );

  const group = (x, y, w, h, title, machine) => (
    <g>
      <rect className={machine ? "tf-group tf-group--machine" : "tf-group"} x={x} y={y} width={w} height={h} rx={12} />
      <text className="tf-title" x={x + 14} y={y + 17}>
        {title}
      </text>
    </g>
  );

  const markers = (id) => (
    <defs>
      <marker id={id} viewBox="0 0 8 8" refX="7.5" refY="4" markerWidth="7" markerHeight="7" orient="auto">
        <path className="tf-head" d="M0.5,0.5L7.5,4L0.5,7.5Z" />
      </marker>
      <marker id={`${id}-start`} viewBox="0 0 8 8" refX="0.5" refY="4" markerWidth="7" markerHeight="7" orient="auto">
        <path className="tf-head" d="M7.5,0.5L0.5,4L7.5,7.5Z" />
      </marker>
    </defs>
  );

  const arrows = (id) => ({
    arrow: (d, dashed) => (
      <path className={dashed ? "tf-line tf-line--dashed" : "tf-line"} d={d} markerEnd={`url(#${id})`} />
    ),
    twoWay: (d) => <path className="tf-line" d={d} markerStart={`url(#${id}-start)`} markerEnd={`url(#${id})`} />,
  });

  const { arrow } = arrows("ab-arrow");
  return (
    <div className="tf not-prose">
      <svg
        viewBox="0 0 600 452"
        role="img"
        aria-label="malbox daemon guest build builds variants of a guest plugin from its source with a build preset: each variant is built with a random embedded configuration marker, post-processed by the build preset's post-link hooks and checked by binary validation, then kept in the variant store. A provisioning step picks a variant by the profile's seed, embeds the guest profile instance's port, directories and TLS credentials into its embedded configuration block, runs the post-configure hooks, and the playbook deploys it under the profile's names. The result is saved in the snapshot."
      >
        {markers("ab-arrow")}
        <g transform="translate(0.5 0.5)">
          {box(220, 4, 160, "Plugin source", "tf-task")}
          {arrow("M300,34V77")}
          {label(300, 56, "malbox daemon guest build")}

          {group(6, 78, 588, 84, "Build preset, for each variant")}
          {box(56, 116, 170, "Build, random marker")}
          {arrow("M226,131H264")}
          {box(265, 116, 140, "post-link hooks")}
          {arrow("M405,131H443")}
          {box(444, 116, 100, "Binary validation")}

          {arrow("M300,162V205")}
          <path className="tf-box" d="M245,212a55,6 0 0 0 110,0a55,6 0 0 0 -110,0v28a55,6 0 0 0 110,0v-28" />
          <text className="tf-text" x={300} y={232}>
            Variants
          </text>
          {arrow("M300,246V262Q300,272 290,272H170Q160,272 160,282V327")}
          {label(226, 259, "picked by guest profile seed")}

          {box(25, 206, 150, "Guest profile instance", "tf-box tf-box--machine")}
          {arrow("M100,236V327")}
          {label(100, 262, "port, dirs, TLS")}

          {group(6, 290, 588, 84, "Provisioning step")}
          {box(56, 328, 140, "Embed configuration")}
          {arrow("M196,343H224")}
          {box(225, 328, 140, "post-configure hooks")}
          {arrow("M365,343H393")}
          {box(394, 328, 150, "Playbook deploys")}

          {arrow("M300,374V417")}
          {box(240, 418, 120, "Snapshot", "tf-task")}
        </g>
      </svg>
    </div>
  );
};

export const GuestDetonationDiagram = () => {
  const box = (x, y, w, label, kind = "tf-box") => (
    <g key={label}>
      <rect className={kind} x={x} y={y} width={w} height={30} rx={8} />
      <text className="tf-text" x={x + w / 2} y={y + 15}>
        {label}
      </text>
    </g>
  );

  // A label centred on a line at (cx, cy), on its own background.
  const label = (cx, cy, text) => (
    <foreignObject x={cx - 90} y={cy - 9} width={180} height={18}>
      <div className="tf-edge">
        <span>{text}</span>
      </div>
    </foreignObject>
  );

  const group = (x, y, w, h, title, machine) => (
    <g>
      <rect className={machine ? "tf-group tf-group--machine" : "tf-group"} x={x} y={y} width={w} height={h} rx={12} />
      <text className="tf-title" x={x + 14} y={y + 17}>
        {title}
      </text>
    </g>
  );

  const markers = (id) => (
    <defs>
      <marker id={id} viewBox="0 0 8 8" refX="7.5" refY="4" markerWidth="7" markerHeight="7" orient="auto">
        <path className="tf-head" d="M0.5,0.5L7.5,4L0.5,7.5Z" />
      </marker>
      <marker id={`${id}-start`} viewBox="0 0 8 8" refX="0.5" refY="4" markerWidth="7" markerHeight="7" orient="auto">
        <path className="tf-head" d="M7.5,0.5L0.5,4L7.5,7.5Z" />
      </marker>
    </defs>
  );

  const arrows = (id) => ({
    arrow: (d, dashed) => (
      <path className={dashed ? "tf-line tf-line--dashed" : "tf-line"} d={d} markerEnd={`url(#${id})`} />
    ),
    twoWay: (d) => <path className="tf-line" d={d} markerStart={`url(#${id}-start)`} markerEnd={`url(#${id})`} />,
  });

  const { arrow, twoWay } = arrows("gd-arrow");
  return (
    <div className="tf not-prose">
      <svg
        viewBox="0 0 600 296"
        role="img"
        aria-label="The daemon connects to the guest agent and other guest plugins over gRPC with mutual TLS, using the snapshot guest profile's ports. The guest plugins and samples launched by the default process creator run as the profile's account. The guest agent creates, resumes, waits for and kills the sample process. Guest plugins refuse connections originating inside the guest."
      >
        {markers("gd-arrow")}
        <g transform="translate(0.5 0.5)">
          {box(250, 4, 100, "Daemon", "tf-task")}
          {twoWay("M300,35V133")}
          {label(300, 82, "mutual TLS, guest profile port")}
          {twoWay("M351,19H506V133")}
          {label(506, 82, "gRPC")}

          {group(6, 100, 588, 190, "Analysis machine, as the guest profile's account", true)}
          {box(200, 134, 200, "Guest agent", "tf-plugin")}
          {box(436, 134, 140, "Guest plugins", "tf-plugin")}

          {arrow("M260,164V237")}
          {label(260, 200, "create, resume")}
          {arrow("M340,237V165", true)}
          {label(340, 200, "refused")}
          {box(200, 238, 200, "Sample")}
        </g>
      </svg>
    </div>
  );
};

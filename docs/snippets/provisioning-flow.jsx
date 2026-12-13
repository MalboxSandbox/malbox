// The course of one provisioning step, drawn by hand in the style of the task
// flow (snippets/task-flow.jsx): restore a snapshot, start the machine, run the
// playbook, stop the machine and save a snapshot a later step can start from.
// Coordinates are in a 600 x 484 box; the spine runs down x = 300.
// Styles live under `.tf-` in /custom.css. The arrow marker id is fixed, so use
// the diagram once per page.

export const ProvisioningFlow = () => {
  const box = (x, y, w, label, kind = "tf-box") => (
    <g key={label}>
      <rect className={kind} x={x} y={y} width={w} height={30} rx={8} />
      <text className="tf-text" x={x + w / 2} y={y + 15}>
        {label}
      </text>
    </g>
  );

  const arrow = (d, dashed) => (
    <path className={dashed ? "tf-line tf-line--dashed" : "tf-line"} d={d} markerEnd="url(#pv-arrow)" />
  );

  // A label centred on a line at (cx, cy), on its own background.
  const label = (cx, cy, text) => (
    <foreignObject x={cx - 80} y={cy - 9} width={160} height={18}>
      <div className="tf-edge">
        <span>{text}</span>
      </div>
    </foreignObject>
  );

  return (
    <div className="tf not-prose">
      <svg
        viewBox="0 0 600 484"
        role="img"
        aria-label="A provisioning step restores a snapshot, base by default, then starts the machine. Once the machine is reachable, the playbook runs, with the guest plugins named by --plugins. If the playbook fails, the step is recorded as failed. If it succeeds, the machine is stopped and, with --snapshot, a snapshot is saved. A later step can start from that snapshot with --revert-to."
      >
        <defs>
          <marker id="pv-arrow" viewBox="0 0 8 8" refX="7.5" refY="4" markerWidth="7" markerHeight="7" orient="auto">
            <path className="tf-head" d="M0.5,0.5L7.5,4L0.5,7.5Z" />
          </marker>
        </defs>
        <g transform="translate(0.5 0.5)">
          {box(220, 4, 160, "Provisioning step", "tf-task")}
          {arrow("M300,34V77")}
          {label(300, 56, "base by default")}

          {box(225, 78, 150, "Restore snapshot")}
          {arrow("M300,108V135")}

          {box(232, 136, 136, "Start machine", "tf-box tf-box--machine")}
          {arrow("M300,166V209")}
          {label(300, 188, "machine reachable")}

          {box(14, 210, 120, "Guest plugins", "tf-plugin")}
          {arrow("M134,225H231")}
          {label(183, 225, "--plugins")}
          {box(232, 210, 136, "Run playbook")}
          {arrow("M300,240V267")}

          <path className="tf-box" d="M300,268L362,300L300,332L238,300Z" />
          <text className="tf-text" x={300} y={300}>
            Succeeded?
          </text>

          {arrow("M238,300H169")}
          {label(204, 300, "no")}
          {box(22, 285, 146, "Recorded as failed")}

          {arrow("M300,332V375")}
          {label(300, 354, "yes")}

          {box(232, 376, 136, "Stop machine", "tf-box tf-box--machine")}
          {arrow("M300,406V449")}
          {label(300, 428, "--snapshot")}

          {box(240, 450, 120, "Snapshot", "tf-task")}

          {arrow("M360,465H516Q528,465 528,453V105Q528,93 516,93H376", true)}
          {label(528, 279, "--revert-to")}
        </g>
      </svg>
    </div>
  );
};

// The components of the orchestrator and the plugins they drive, drawn by hand in
// the style of the task flow (snippets/task-flow.jsx).
// Coordinates are in a 600 x 516 box; the spine runs down x = 300.
// Styles live under `.tf-` in /custom.css. The arrow marker ids are fixed, so use
// the diagram once per page.

export const OrchestratorDiagram = () => {
  const box = (x, y, w, label, kind = "tf-box") => (
    <g key={label}>
      <rect className={kind} x={x} y={y} width={w} height={30} rx={8} />
      <text className="tf-text" x={x + w / 2} y={y + 15}>
        {label}
      </text>
    </g>
  );

  const arrow = (d, dashed) => (
    <path className={dashed ? "tf-line tf-line--dashed" : "tf-line"} d={d} markerEnd="url(#od-arrow)" />
  );

  const twoWay = (d) => (
    <path className="tf-line" d={d} markerStart="url(#od-arrow-start)" markerEnd="url(#od-arrow)" />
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
        viewBox="0 0 600 516"
        role="img"
        aria-label="The HTTP API sends submit, cancel and rescan requests to the coordinator. Inside the orchestrator, the coordinator starts one task actor per task, the task actor plans jobs and releases them to the job queue, executors claim them, and executors report each finished job back to the task actor. Executors talk to guest plugins over gRPC and launch the sample in the analysis machine, and talk to native host plugins over IPC and to WASM host plugins through wasmtime."
      >
        <defs>
          <marker id="od-arrow" viewBox="0 0 8 8" refX="7.5" refY="4" markerWidth="7" markerHeight="7" orient="auto">
            <path className="tf-head" d="M0.5,0.5L7.5,4L0.5,7.5Z" />
          </marker>
          <marker id="od-arrow-start" viewBox="0 0 8 8" refX="0.5" refY="4" markerWidth="7" markerHeight="7" orient="auto">
            <path className="tf-head" d="M7.5,0.5L0.5,4L7.5,7.5Z" />
          </marker>
        </defs>
        <g transform="translate(0.5 0.5)">
          <rect className="tf-group" x={6} y={72} width={588} height={308} rx={12} />
          <text className="tf-title" x={20} y={89}>
            Orchestrator
          </text>

          {box(250, 4, 100, "HTTP API", "tf-task")}
          {arrow("M300,34V99")}
          {label(300, 53, "submit, cancel, rescan")}

          {box(240, 100, 120, "Coordinator")}
          {arrow("M300,130V173")}
          {label(300, 152, "one per task")}

          {box(245, 174, 110, "Task actor")}
          {arrow("M300,204V247")}
          {label(300, 226, "plan, release")}

          <path className="tf-box" d="M245,254a55,6 0 0 0 110,0a55,6 0 0 0 -110,0v28a55,6 0 0 0 110,0v-28" />
          <text className="tf-text" x={300} y={274}>
            Job queue
          </text>
          {arrow("M300,288V331")}
          {label(300, 310, "claim")}

          {box(30, 332, 540, "Executors")}

          {arrow("M440,332V201Q440,189 428,189H356", true)}
          {label(440, 262, "job finished")}

          <rect className="tf-group tf-group--machine" x={6} y={430} width={286} height={80} rx={12} />
          <text className="tf-title" x={20} y={447}>
            Analysis machine
          </text>
          {box(48, 464, 116, "Guest plugins", "tf-plugin")}
          {box(180, 464, 100, "Sample")}

          <rect className="tf-group" x={308} y={430} width={286} height={80} rx={12} />
          <text className="tf-title" x={322} y={447}>
            Host plugins
          </text>
          {box(356, 464, 104, "Native", "tf-plugin")}
          {box(476, 464, 104, "WASM", "tf-plugin")}

          {twoWay("M106,363V463")}
          {label(106, 405, "gRPC")}
          {arrow("M230,362V463")}
          {label(230, 405, "launch")}
          {twoWay("M408,363V463")}
          {label(408, 405, "IPC")}
          {twoWay("M528,363V463")}
          {label(528, 405, "wasmtime")}
        </g>
      </svg>
    </div>
  );
};

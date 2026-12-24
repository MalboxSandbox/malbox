// The path of a task, drawn by hand so every line meets its box: submission,
// type identification, the analyse decision, the stages, reports, the final stage.
// Coordinates are in a 600 x 524 box; the spine runs down x = 300.
// Styles live under `.tf-` in /custom.css. The arrow marker id is fixed, so use
// the diagram once per page.

export const TaskFlow = () => {
  const stages = ["filter", "extract", "static", "dynamic", "post", "review"];

  const box = (x, y, w, label, kind = "tf-box") => (
    <g key={label}>
      <rect className={kind} x={x} y={y} width={w} height={30} rx={8} />
      <text className="tf-text" x={x + w / 2} y={y + 15}>
        {label}
      </text>
    </g>
  );

  const arrow = (d, dashed) => (
    <path className={dashed ? "tf-line tf-line--dashed" : "tf-line"} d={d} markerEnd="url(#tf-arrow)" />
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
        viewBox="0 0 600 524"
        role="img"
        aria-label="A submission becomes the root artifact. Each artifact has its type identified and is then either stored or dropped, or analysed in the stages filter, extract, static, dynamic, post and review. Child artifacts from the stages go back to type identification. The stages produce reports; when no job is left, the final stage runs final-stage host plugins and task connectors, and the task completes."
      >
        <defs>
          <marker id="tf-arrow" viewBox="0 0 8 8" refX="7.5" refY="4" markerWidth="7" markerHeight="7" orient="auto">
            <path className="tf-head" d="M0.5,0.5L7.5,4L0.5,7.5Z" />
          </marker>
        </defs>
        <g transform="translate(0.5 0.5)">
          {box(244, 4, 112, "Submission", "tf-task")}
          {arrow("M300,34V77")}
          {label(300, 56, "root artifact")}

          {box(238, 78, 124, "Identify type")}
          {arrow("M300,108V135")}

          <path className="tf-box" d="M300,136L362,168L300,200L238,168Z" />
          <text className="tf-text" x={300} y={168}>
            Analyse?
          </text>

          {arrow("M362,168H431")}
          {label(397, 168, "no")}
          {box(432, 153, 146, "Stored or dropped")}

          {arrow("M300,200V243")}
          {label(300, 222, "yes")}

          <rect className="tf-group" x={6} y={244} width={588} height={84} rx={12} />
          <text className="tf-title" x={20} y={261}>
            Stages
          </text>
          {stages.map((name, i) => (
            <g key={name}>
              {box(17 + i * 98, 282, 76, name, name === "dynamic" ? "tf-box tf-box--machine" : "tf-plugin")}
              {i > 0 && arrow(`M${17 + i * 98 - 22},297H${17 + i * 98 - 1}`)}
            </g>
          ))}

          {arrow("M120,244V105Q120,93 132,93H237", true)}
          {label(120, 174, "child artifacts")}

          {arrow("M300,328V355")}
          {box(252, 356, 96, "Reports")}
          {arrow("M300,386V429")}
          {label(300, 408, "no job left")}
          {box(230, 430, 140, "Final stage", "tf-plugin")}
          {arrow("M300,460V487")}
          {box(234, 488, 132, "Task completed", "tf-task")}
        </g>
      </svg>
    </div>
  );
};

// The course of a detonation session, drawn by hand in the style of the task
// flow (snippets/task-flow.jsx): the sample is placed under the guest profile's
// names, plugins get ready, the built-in sequence or a run_detonation plugin launches the
// sample, the observation window, stop and results.
// Coordinates are in a 600 x 628 box; the spine runs down x = 300. Everything
// below "Place sample" is drawn in a group shifted down by 74.
// Styles live under `.tf-` in /custom.css. The arrow marker ids are fixed, so use
// the diagram once per page.

export const DetonationDiagram = () => {
  const box = (x, y, w, label, kind = "tf-box") => (
    <g key={label}>
      <rect className={kind} x={x} y={y} width={w} height={30} rx={8} />
      <text className="tf-text" x={x + w / 2} y={y + 15}>
        {label}
      </text>
    </g>
  );

  const arrow = (d, dashed) => (
    <path className={dashed ? "tf-line tf-line--dashed" : "tf-line"} d={d} markerEnd="url(#ld-arrow)" />
  );

  const twoWay = (d) => (
    <path className="tf-line" d={d} markerStart="url(#ld-arrow-start)" markerEnd="url(#ld-arrow)" />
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
        viewBox="0 0 600 628"
        role="img"
        aria-label="A detonation job places the sample and its archive siblings in the guest under names drawn from the snapshot's guest profile. It then chooses a detonation package and waits for its plugins to get ready. Without a plugin that runs the detonation, the package's prepare steps run and the sample is launched; with one, that plugin asks for the launch. The default process creator creates the sample suspended, tells the plugins its process id, and resumes it. During the observation window, package rules or the running plugin react to events, and the guest can be rebooted up to twice. On timeout, a stop or a cancel, the plugins are stopped and their results collected into the detonation lifecycle report and the plugin reports."
      >
        <defs>
          <marker id="ld-arrow" viewBox="0 0 8 8" refX="7.5" refY="4" markerWidth="7" markerHeight="7" orient="auto">
            <path className="tf-head" d="M0.5,0.5L7.5,4L0.5,7.5Z" />
          </marker>
          <marker id="ld-arrow-start" viewBox="0 0 8 8" refX="0.5" refY="4" markerWidth="7" markerHeight="7" orient="auto">
            <path className="tf-head" d="M7.5,0.5L0.5,4L7.5,7.5Z" />
          </marker>
        </defs>
        <g transform="translate(0.5 0.5)">
          {box(230, 4, 140, "Detonation job", "tf-task")}
          {arrow("M300,34V77")}

          {box(225, 78, 150, "Place sample")}
          {arrow("M431,93H376")}
          {label(403, 93, "names")}
          {box(432, 78, 140, "Guest profile", "tf-box tf-box--machine")}
        </g>
        <g transform="translate(0.5 74.5)">
          {arrow("M300,34V77")}
          {label(300, 56, "package chosen")}

          {box(225, 78, 150, "Plugins get ready")}
          {arrow("M300,108V135")}

          <path className="tf-box" d="M300,136L362,168L300,200L238,168Z" />
          <text className="tf-text" x={300} y={168}>
            Runner plugin?
          </text>

          {arrow("M238,168H181")}
          {label(209, 168, "no")}
          {box(40, 153, 140, "Prepare steps")}

          {arrow("M362,168H431")}
          {label(397, 168, "yes")}
          {box(432, 153, 140, "run_detonation plugin", "tf-plugin")}

          {arrow("M110,183V243")}
          {arrow("M502,183V243", true)}
          {label(502, 213, "launch")}

          <rect className="tf-group" x={6} y={244} width={588} height={84} rx={12} />
          <text className="tf-title" x={20} y={261}>
            Default creator (malbox.agent)
          </text>
          {box(45, 282, 150, "Create suspended")}
          {arrow("M195,297H234")}
          {box(235, 282, 170, "Tell plugins the PID")}
          {arrow("M405,297H444")}
          {box(445, 282, 110, "Resume")}

          {arrow("M300,328V371")}
          {label(300, 350, "sample runs")}

          {box(24, 372, 96, "Events")}
          {arrow("M120,387H209")}
          {label(165, 387, "rules, runner")}

          {box(210, 372, 180, "Observation window", "tf-box tf-box--machine")}

          {twoWay("M391,387H479")}
          {label(435, 387, "up to twice")}
          {box(480, 372, 96, "Reboot")}

          {arrow("M300,402V445")}
          {label(300, 424, "timeout, stop, cancel")}

          {box(225, 446, 150, "Stop and collect")}
          {arrow("M300,476V519")}
          {box(200, 520, 200, "Launch and plugin reports", "tf-task")}
        </g>
      </svg>
    </div>
  );
};

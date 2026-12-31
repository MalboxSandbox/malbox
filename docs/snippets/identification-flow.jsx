export const IdentificationFlow = () => {
  const box = (x, width, text, kind = "tf-box") => (
    <g>
      <rect className={kind} x={x} y={5} width={width} height={34} rx={8} />
      <text className="tf-text" x={x + width / 2} y={22}>{text}</text>
    </g>
  );

  const branch = (x, condition, title, detail) => (
    <g transform={`translate(${x} 0)`}>
      <path className="tf-line" d="M46,39V93 M178,94V40" />
      <path className="tf-head" d="M42,87h8l-4,7Z M174,46h8l-4,-7Z" />
      <foreignObject x={-34} y={57} width={160} height={18}>
        <div className="tf-edge"><span>{condition}</span></div>
      </foreignObject>
      <rect className="tf-group" x={0} y={94} width={224} height={60} rx={10} />
      <text className="tf-text" x={112} y={114}>{title}</text>
      <text className="tf-title" textAnchor="middle" x={112} y={135}>{detail}</text>
    </g>
  );

  const next = (x) => (
    <g transform={`translate(${x} 22)`}>
      <path className="tf-line" d="M0,0H23" />
      <path className="tf-head" d="M17,-4v8l7,-4Z" />
    </g>
  );

  return (
    <div
      className="tf identify-flow not-prose"
      role="img"
      aria-label="For a non-empty file, libmagic supplies a MIME type and description. A magic rule match skips the mapping table. Structural checks and YARA rules refine the type. Only unknown or plain text files need fallback checks: Magika for files of at least 200 bytes, then a MIME lookup if needed. Malbox records the final artifact type."
    >
      <svg viewBox="0 0 344 160" aria-hidden="true">
        <path className="tf-line identify-wrap" d="M343,22H346Q356,22 356,32V170Q356,180 346,180H46Q36,180 36,190V212Q36,222 46,222H52" />
        {box(1, 80, "libmagic")}
        {next(81)}
        {box(105, 94, "Magic rules")}
        {next(199)}
        {box(223, 120, "Structural checks")}
        {branch(106, "no match", "Mapping table", "MIME type, description, extension")}
      </svg>
      <svg viewBox="0 0 256 160" aria-hidden="true">
        {next(0)}
        {box(24, 96, "YARA rules")}
        {next(120)}
        {box(144, 110, "Artifact type", "tf-task")}
        {branch(24, "unknown or text/plain", "Magika for files of 200+ bytes", "Then a MIME lookup if needed")}
      </svg>
    </div>
  );
};

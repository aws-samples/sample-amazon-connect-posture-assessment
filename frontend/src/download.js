// Browser-local downloads. Nothing leaves the reader's machine.

export function downloadBlob(blob, filename) {
  if (!window.URL || !window.URL.createObjectURL) {
    throw new Error('This browser does not support local file downloads.');
  }
  const url = window.URL.createObjectURL(blob);
  try {
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    link.hidden = true;
    document.body.appendChild(link);
    link.click();
    link.remove();
  } finally {
    window.setTimeout(() => window.URL.revokeObjectURL(url), 1000);
  }
}

export function downloadText(filename, content, mediaType) {
  downloadBlob(new Blob([content], { type: mediaType || 'text/plain;charset=utf-8' }), filename);
}

// Reduce flow names/IDs to a portable filename component.
export function safeFilenamePart(value) {
  let text = String(value || '');
  if (text.normalize) text = text.normalize('NFKD');
  text = text
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[\u0000-\u001f\u007f]/g, '')
    .replace(/[^A-Za-z0-9._-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^[._-]+|[._-]+$/g, '')
    .slice(0, 80);
  if (/^(con|prn|aux|nul|com[1-9]|lpt[1-9])$/i.test(text)) text = '';
  return text || 'journey';
}

const CSV_COLUMNS = [
  ['check_id', 'Check ID'],
  ['check_name', 'Check Name'],
  ['pillar', 'Pillar'],
  ['severity', 'Severity'],
  ['status', 'Execution Status'],
  ['disposition', 'Disposition'],
  ['resource_type', 'Resource Type'],
  ['resource_id', 'Resource ID'],
  ['instance_id', 'Instance ID'],
  ['instance', 'Instance'],
  ['description', 'Observed Result'],
  ['reason', 'Why This Is Assessed'],
  ['evidence_source', 'Evidence Source'],
  ['proof_limitations', 'Proof Limitations'],
  ['developer_admin_meaning', 'Developer/Admin Meaning'],
  ['remediation', 'Action'],
  ['verification_criteria', 'Verification Criteria'],
  ['responsible_function', 'Responsible Function'],
  ['primary_lens_reference', 'Primary Lens Reference'],
];

// Characters spreadsheet apps skip before deciding whether a cell is a formula.
// eslint-disable-next-line no-control-regex
const CSV_LEADING_IGNORED = /^[\u0000-\u0020\u007f-\u00a0\u200b-\u200f\u2028\u2029\ufeff]*/;

export function csvCell(value) {
  // Prefix formula-leading cells so spreadsheet apps treat them as text. Leading
  // whitespace/control characters are ignored when testing, as Excel ignores them.
  let text = String(value ?? '');
  if (/^[\t\r]/.test(text) || /^[=+\-@|]/.test(text.replace(CSV_LEADING_IGNORED, ''))) text = `'${text}`;
  return `"${text.replace(/"/g, '""')}"`;
}

// UTF-8 BOM so Excel detects the encoding; CRLF line endings per RFC 4180.
export function findingsCsv(findings) {
  const header = CSV_COLUMNS.map(([, label]) => csvCell(label)).join(',');
  const rows = findings.map((f) => CSV_COLUMNS.map(([key]) => csvCell(f[key])).join(','));
  return `\ufeff${[header, ...rows].join('\r\n')}`;
}

export function reportJson(data) {
  const { service_icon: _icon, ...report } = data;
  if (!report.scope_instance_id) return JSON.stringify(report, null, 2);

  const {
    raw_data: _raw,
    execution_errors: _errors,
    posture_roadmap: _roadmap,
    summary: _summary,
    ...scoped
  } = report;
  const { findings, stats } = scoped;
  const countStatus = (status) => findings.filter((finding) => finding.status === status).length;
  const summary = {
    total_checks: stats.total_checks,
    passed_checks: countStatus('pass'),
    failed_checks: countStatus('fail'),
    error_checks: countStatus('error'),
    skipped_checks: countStatus('skipped'),
    not_applicable_checks: countStatus('not_applicable'),
    critical_findings: stats.severity_breakdown.critical,
    high_findings: stats.severity_breakdown.high,
    medium_findings: stats.severity_breakdown.medium,
    low_findings: stats.severity_breakdown.low,
    registered_checks: stats.registered_checks,
    journey_findings: stats.journey_findings,
    control_findings: stats.control_findings,
    manual_review_findings: stats.manual_review_findings,
    informational_findings: stats.informational_findings,
    scored_control_passes: stats.scored_control_passes,
    scored_control_failures: stats.scored_control_failures,
    unevaluated_controls: stats.unevaluated_controls,
    not_applicable_controls: stats.not_applicable_controls,
    scored_control_numerator: stats.scored_control_numerator,
    scored_control_denominator: stats.scored_control_denominator,
  };
  return JSON.stringify({ ...scoped, summary }, null, 2);
}

// PNG exports are rasterized from the SVG export, capped so a huge flow can't
// exhaust browser canvas memory.
const MAX_PNG_DIMENSION = 8192;
const MAX_PNG_PIXELS = 32000000;

// Output size for a PNG rendered from an SVG of the given size, or null when the
// size is unusable. Never upscales; downscales to stay within both caps.
export function pngOutputSize(width, height) {
  const w = Number(width);
  const h = Number(height);
  if (!Number.isFinite(w) || !Number.isFinite(h) || w <= 0 || h <= 0) return null;
  const scale = Math.min(1, MAX_PNG_DIMENSION / w, MAX_PNG_DIMENSION / h, Math.sqrt(MAX_PNG_PIXELS / (w * h)));
  return { width: Math.max(1, Math.floor(w * scale)), height: Math.max(1, Math.floor(h * scale)) };
}

export function downloadSvgAsPng(svg, filename) {
  return new Promise((resolve, reject) => {
    const size = svg && svg.content ? pngOutputSize(svg.width, svg.height) : null;
    if (!size) {
      reject(new Error(svg && svg.content ? 'PNG dimensions are invalid.' : 'PNG export is unavailable.'));
      return;
    }
    const { width: outW, height: outH } = size;
    const sourceUrl = window.URL.createObjectURL(new Blob([svg.content], { type: 'image/svg+xml;charset=utf-8' }));
    const image = new Image();
    const finish = (error) => {
      window.URL.revokeObjectURL(sourceUrl);
      if (error) reject(error);
      else resolve();
    };
    image.onload = () => {
      try {
        const canvas = document.createElement('canvas');
        canvas.width = outW;
        canvas.height = outH;
        const context = canvas.getContext('2d');
        if (!context) throw new Error('Canvas rendering is unavailable.');
        context.fillStyle = '#ffffff';
        context.fillRect(0, 0, outW, outH);
        context.drawImage(image, 0, 0, outW, outH);
        canvas.toBlob((blob) => {
          if (!blob) {
            finish(new Error('Could not create the PNG image.'));
            return;
          }
          try {
            downloadBlob(blob, filename);
            finish();
          } catch (error) {
            finish(error);
          }
        }, 'image/png');
      } catch (error) {
        finish(error);
      }
    };
    image.onerror = () => finish(new Error('Could not read the SVG for PNG conversion.'));
    image.src = sourceUrl;
  });
}

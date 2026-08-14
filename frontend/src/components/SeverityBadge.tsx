interface SeverityBadgeProps {
  severity: string;
  large?: boolean;
}

const SEV: Record<string, { bg: string; text: string; label: string }> = {
  critical: { bg: '#ef444420', text: '#ef4444', label: 'Критично' },
  high: { bg: '#f9731620', text: '#f97316', label: 'Высокое' },
  medium: { bg: '#eab30820', text: '#eab308', label: 'Среднее' },
  low: { bg: '#3b82f620', text: '#3b82f6', label: 'Низкое' },
  info: { bg: '#64748b20', text: '#94a3b8', label: 'Инфо' },
};

export default function SeverityBadge({ severity, large }: SeverityBadgeProps) {
  const s = SEV[severity] || SEV.info;
  return (
    <span
      className={`inline-flex items-center rounded-full font-medium ${large ? 'px-2.5 py-1 text-xs' : 'px-2 py-0.5 text-[11px]'}`}
      style={{ background: s.bg, color: s.text }}
    >
      {s.label}
    </span>
  );
}

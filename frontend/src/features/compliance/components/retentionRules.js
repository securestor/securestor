// What the retention screens say about rules and runs.
import { FALLBACK_FORMATS } from '../../repositories/utils/createRepository';

export const PROTECTION_LABELS = {
  legal_hold: 'Under legal hold',
  release: 'In a product release',
  promoted_build: 'In a promoted build',
};

export const typeLabel = (type) => FALLBACK_FORMATS.find((f) => f.value === type)?.label || type;

const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;
const day = (d) => d.toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' });

export function humanBytes(n) {
  if (!n) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
  return i === 0 ? `${v} B` : `${v.toFixed(1)} ${units[i]}`;
}

// describeRule says in words what a rule does.
export function describeRule(rule) {
  const parts = [];
  if (rule.max_age_days) parts.push(`older than ${plural(rule.max_age_days, 'day')}`);
  if (rule.keep_latest) parts.push(`beyond the newest ${rule.keep_latest} of each artifact`);
  if (!parts.length) return '';
  let where = rule.repository_name ? ` in ${rule.repository_name}` : ' in every repository';
  if (rule.artifact_types?.length) where += ` (${rule.artifact_types.join(', ')})`;
  if (rule.name_pattern) where += ` named ${rule.name_pattern}`;
  return `Versions ${parts.join(' and ')}${where}.`;
}

// suggestName names a rule after what it does, until the user names it.
export function suggestName(body, repositoryName) {
  const what = [
    body.max_age_days && `older than ${plural(body.max_age_days, 'day')}`,
    body.keep_latest && `keep newest ${body.keep_latest}`,
  ].filter(Boolean).join(', ');
  if (!what) return '';
  const where = [repositoryName || 'All repositories', body.name_pattern].filter(Boolean).join(' / ');
  return `${where}: ${what}`.slice(0, 200);
}

// runSummary says in a line what a run did.
export function runSummary(run) {
  if (run.status === 'failed') return run.error || 'The run failed.';
  if (run.matched === 0) return 'No versions matched';
  const done = run.mode === 'delete'
    ? `${run.deleted} deleted (${humanBytes(run.bytes_freed)})`
    : `${run.matched - run.protected} would be deleted`;
  const extra = [];
  if (run.protected) extra.push(`${run.protected} protected`);
  if (run.deferred) extra.push(`${run.deferred} left for the next run`);
  if (run.failed) extra.push(`${run.failed} failed`);
  return extra.length ? `${done}; ${extra.join(', ')}` : done;
}

export function ruleBody(form) {
  const num = (v) => (v === '' || v === null || v === undefined ? undefined : Number(v));
  return {
    name: form.name.trim(), description: form.description.trim(), mode: form.mode, enabled: form.enabled,
    repository_id: form.repository_id || undefined, artifact_types: form.artifact_types, name_pattern: form.name_pattern.trim(),
    max_age_days: num(form.max_age_days), keep_latest: num(form.keep_latest),
    protect_released: form.protect_released, protect_promoted: form.protect_promoted,
    max_deletions_per_run: num(form.max_deletions_per_run),
  };
}

// explainNothing says why a rule would delete nothing now: the first setting
// that leaves no version, and what can be changed ("clear_types", "clear_name"
// or "pick_name"). It returns null when the rule would delete something.
export function explainNothing(preview, body, repositoryName, now = new Date()) {
  const scope = preview?.scope;
  if (!scope || preview.would_delete > 0) return null;
  const where = repositoryName || 'Your organization';
  if (preview.matched > 0) {
    return { title: 'Everything it matches is protected', text: `${plural(preview.matched, 'version')} matched, but must be kept for the reasons below.` };
  }
  if (scope.in_repository === 0) {
    return { title: 'Nothing here yet', text: `${where} has no artifacts yet. The rule will apply to what is uploaded later.` };
  }
  if (scope.of_type === 0) {
    return {
      title: 'No artifact has this type',
      text: `${where} has no ${body.artifact_types.map(typeLabel).join(' or ')} artifacts, only ${scope.types.map(typeLabel).join(', ')}.`,
      fix: 'clear_types',
    };
  }
  if (scope.named === 0) {
    return {
      title: `No artifact is named “${body.name_pattern}”`,
      text: 'The whole name must match, with the same capitals. Use * for any text, for example app-*.',
      fix: scope.names.length ? 'pick_name' : 'clear_name',
    };
  }
  const looked = `${plural(scope.named, 'version')} looked at`;
  if (body.max_age_days && scope.old_enough === 0) {
    const due = new Date(new Date(scope.oldest_at).getTime() + body.max_age_days * 86400000);
    const wait = due > now ? ` It will be ${plural(body.max_age_days, 'day')} old on ${day(due)}.` : '';
    return {
      title: 'Nothing is old enough yet',
      text: `${looked}. The oldest was added on ${day(new Date(scope.oldest_at))}.${wait} Age counts from the upload.`,
    };
  }
  if (body.keep_latest && scope.beyond_newest === 0) {
    return {
      title: 'Nothing is beyond the newest',
      text: `${looked}. No artifact has more than ${plural(body.keep_latest, 'version')}, so all are kept.`,
    };
  }
  if (body.max_age_days && body.keep_latest) {
    return {
      title: 'The old versions are still among the newest',
      text: `${looked}. ${scope.old_enough} ${scope.old_enough === 1 ? 'is' : 'are'} old enough, but among the newest ${body.keep_latest} of the artifact.`,
    };
  }
  return { title: 'Nothing to delete now', text: `${looked}. Images pushed without a tag are left alone for a day.` };
}

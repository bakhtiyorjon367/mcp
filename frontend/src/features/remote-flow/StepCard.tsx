import type { NotePair, StepNote } from './stepNotes';
import './StepCard.scss';

// One demo step, shown openly next to its arrow: the status code, the key: value pairs sent (→)
// and the ones that came back (←). A step that is only the reply (its request was an earlier step)
// shows just what came back. Long values are cut at the card's edge.

function statusTone(status: number): string {
  if (status >= 400) return 'tone-error';
  if (status >= 300) return 'tone-redirect';
  return 'tone-ok';
}

function Pairs({ dir, pairs }: { dir: '→' | '←'; pairs: NotePair[] }) {
  return (
    <ul className="step-card__pairs" aria-label={dir === '→' ? 'sent' : 'returned'}>
      {pairs.map(([key, value], i) => (
        <li key={`${key}-${i}`} className="step-card__pair">
          <span className="step-card__dir" aria-hidden="true">
            {i === 0 ? dir : ''}
          </span>
          <span className="step-card__key">{key}:</span>
          <span className="step-card__value">{value}</span>
        </li>
      ))}
    </ul>
  );
}

export function StepCard({
  step,
  note,
  replied,
  replyOnly = false,
}: {
  step: number;
  note: StepNote;
  replied: boolean;
  replyOnly?: boolean;
}) {
  return (
    <div className="step-card">
      <div className="step-card__head">
        <span className="step-card__n">{step}</span>
        {/* Long paths wrap after a slash, not mid-word. */}
        <span className="step-card__title">{note.title.replace(/\//g, '/\u200B')}</span>
        {!note.ghost && replied && note.status !== null && (
          <span className={`step-card__status ${statusTone(note.status)}`}>{note.status}</span>
        )}
      </div>
      {!replyOnly && note.sent.length > 0 && <Pairs dir="→" pairs={note.sent} />}
      {replied && note.got.length > 0 && <Pairs dir="←" pairs={note.got} />}
    </div>
  );
}

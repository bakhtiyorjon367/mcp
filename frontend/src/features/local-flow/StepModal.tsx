import { IconChevronLeft, IconChevronRight } from '../../shared/icons';
import { Modal } from '../../shared/Modal';
import { FlowArrow } from '../events/badges';
import { JsonView } from '../events/JsonView';
import { LOCAL_NODE_NAME, PHASE_DETAIL, PHASE_LABEL, STEPS } from './steps';
import './StepModal.scss';

// The payloads that travel on one arrow of the local walkthrough (or all steps), with prev / next.

interface StepModalProps {
  index: number;
  /** Step indices to page through — e.g. only the steps on the arrow that was clicked. */
  within?: number[];
  onIndex: (i: number) => void;
  onClose: () => void;
}

export function StepModal({ index, within, onIndex, onClose }: StepModalProps) {
  const step = STEPS[index];
  if (!step) return null;
  const order = within && within.length ? within : STEPS.map((_, i) => i);
  const at = Math.max(0, order.indexOf(index));
  const prev = at > 0 ? order[at - 1]! : null;
  const next = at < order.length - 1 ? order[at + 1]! : null;
  const counter = order.length > 1 ? `Message ${at + 1} of ${order.length} on this arrow · ` : '';

  return (
    <Modal
      title={`Step ${step.id} · ${step.title}`}
      subtitle={`${within && within.length < STEPS.length ? counter : ''}${step.summary}`}
      onClose={onClose}
      size="lg"
      actions={
        <div className="step-modal__nav">
          <button
            type="button"
            className="icon-btn"
            disabled={prev === null}
            aria-label="Previous message"
            title="Previous message"
            onClick={() => prev !== null && onIndex(prev)}
          >
            <IconChevronLeft size={18} />
          </button>
          <button
            type="button"
            className="icon-btn"
            disabled={next === null}
            aria-label="Next message"
            title="Next message"
            onClick={() => next !== null && onIndex(next)}
          >
            <IconChevronRight size={18} />
          </button>
        </div>
      }
    >
      <div className="step-modal">
        <p className="step-modal__phase">
          <span className={`badge${step.phase === 'question' ? ' badge--accent' : ''}`}>{PHASE_LABEL[step.phase]}</span>
          <span className="muted">{PHASE_DETAIL[step.phase]}</span>
        </p>
        <FlowArrow from={LOCAL_NODE_NAME[step.from]} to={LOCAL_NODE_NAME[step.to]} />
        <ul className="notes">
          {step.notes.map((note, i) => (
            <li key={i}>{note}</li>
          ))}
        </ul>
        {step.payloads.map((payload) => (
          <JsonView key={payload.label} label={payload.label} value={payload.value} expandAll />
        ))}
        <p className="faint step-modal__foot">Illustrative payloads — this side of the lab is a static walkthrough.</p>
      </div>
    </Modal>
  );
}

import type { ReactNode } from 'react';
import { Modal } from '../../shared/Modal';
import './InfoModal.scss';

// Short explanations behind diagram nodes and chips.

export interface InfoContent {
  title: string;
  subtitle?: string;
  body: ReactNode;
}

export function InfoModal({ info, onClose }: { info: InfoContent; onClose: () => void }) {
  return (
    <Modal title={info.title} subtitle={info.subtitle} onClose={onClose} size="sm">
      <div className="info-modal">{info.body}</div>
    </Modal>
  );
}

import { Component, createRef, useEffect, useId, useState } from 'react';
import type { ComponentPropsWithoutRef } from 'react';
import { Modal } from './Modal';
import { t } from './i18n';

type IncompleteSnapshot = { status: 'pending' | 'history-conflict' | 'capacity-incomplete' };
type PollSnapshot = {
  options: readonly { id: string; label: string }[];
  own?: { status: 'choice'; choiceId: string } | { status: 'withdrawn' | 'conflict' };
  tally?: { options: readonly { choiceId: string; votes: number }[]; votingProfiles: number; conflictingProfiles: number };
} & ({ status: 'open'; partial?: true; canClose?: true } | { status: 'closed'; partial?: never });
type ChecklistSnapshot = {
  status: 'ready';
  items: readonly {
    id: string;
    label: { status: 'value'; text: string } | { status: 'conflict'; texts: readonly string[] };
    mark: 'checked' | 'unchecked' | 'conflict';
  }[];
  partial?: true;
  canEdit?: true;
};

// Protected timeline projection. The renderer receives only the viewer's own
// choice and counts authorized by the display policy, with no journal metadata.
export type FriendsInteractiveSnapshot =
  | ({ kind: 'poll' } & (PollSnapshot | IncompleteSnapshot | { status: 'closing-pending' }))
  | ({ kind: 'checklist' } & (ChecklistSnapshot | IncompleteSnapshot));

export type FriendsInteractiveAction =
  | { kind: 'vote'; choiceId: string | null }
  | { kind: 'mark'; itemId: string; checked: boolean }
  | { kind: 'close' }
  | { kind: 'add'; text: string }
  | { kind: 'rename'; itemId: string; text: string }
  | { kind: 'remove'; itemId: string };

export type FriendsInteractiveCreation =
  | { kind: 'poll'; title: string; options: string[]; showInterim: boolean }
  | { kind: 'checklist'; title: string; items: string[] };

type CardActions = { onAction?: (action: FriendsInteractiveAction) => void; pending?: boolean };

const controlSelector = 'button, input[type="checkbox"]';
const availableControl = 'button:not([aria-disabled="true"]), input[type="checkbox"]:not(:disabled):not([aria-disabled="true"])';

// Capture focus before React removes the old controls from the DOM.
class InteractiveCardRegion extends Component<ComponentPropsWithoutRef<'section'>> {
  private region = createRef<HTMLElement>();

  getSnapshotBeforeUpdate() {
    const region = this.region.current;
    const control = region?.ownerDocument.activeElement;
    return control?.matches(controlSelector) && region?.contains(control)
      ? { control, row: control.closest('li') } : null;
  }

  componentDidUpdate(_previous: unknown, _state: unknown, focus: ReturnType<InteractiveCardRegion['getSnapshotBeforeUpdate']>) {
    const region = this.region.current;
    if (!focus || !region || (region.contains(focus.control) && !focus.control.matches(':disabled'))) return;
    const document = region.ownerDocument;
    if (!document.hasFocus() || document.activeElement !== document.body) return;
    const control = (region.contains(focus.row) ? focus.row?.querySelector<HTMLElement>(availableControl) : null)
      ?? region.querySelector<HTMLElement>(availableControl)
      ?? region.querySelector<HTMLElement>('strong[tabindex="-1"]');
    control?.focus({ preventScroll: true });
  }

  render() {
    return <section {...this.props} ref={this.region}/>;
  }
}

const incompleteHistory = 'Часть событий ещё не получена.';
const pendingLabels = {
  pending: incompleteHistory,
  'closing-pending': 'Закрытие получено. Не хватает событий для итога.',
  'history-conflict': 'Обнаружены противоречивые события.',
  'capacity-incomplete': 'История неполная. Достигнут лимит хранения.',
} as const;

const adminLabels = { close: 'Завершить опрос', add: 'Добавить пункт', rename: 'Переименовать пункт', remove: 'Удалить пункт' } as const;
type ChecklistEdit = { kind: 'add' } | { kind: 'rename' | 'remove'; itemId: string };
type CardEdit = { kind: 'close' } | ChecklistEdit;

function InteractiveAdminDialog({ edit, itemText, pending, onCancel, onAction }: {
  edit: CardEdit; itemText?: string; pending?: boolean; onCancel(): void; onAction(action: FriendsInteractiveAction): void;
}) {
  const [text, setText] = useState(edit.kind === 'rename' ? itemText ?? '' : '');
  const formId = useId();
  const needsText = edit.kind === 'add' || edit.kind === 'rename';
  const trimmed = text.trim();
  const valid = !needsText || (!!trimmed && Array.from(trimmed).length <= 300);
  function submit() {
    if (pending || !valid) return;
    if (edit.kind === 'add') onAction({ kind: 'add', text: trimmed });
    else if (edit.kind === 'rename') onAction({ kind: 'rename', itemId: edit.itemId, text: trimmed });
    else if (edit.kind === 'remove') onAction({ kind: 'remove', itemId: edit.itemId });
    else onAction({ kind: 'close' });
    onCancel();
  }
  return <Modal title={t(adminLabels[edit.kind])} onClose={onCancel} className="poll-dialog"
    footer={<div className="modal-actions">
      <button type="button" onClick={onCancel} autoFocus={!needsText}>{t('Отмена')}</button>
      <button type="submit" form={formId} className="primary" aria-disabled={pending || !valid || undefined}>
        {t(needsText ? 'Сохранить' : adminLabels[edit.kind])}
      </button>
    </div>}>
    <form id={formId} onSubmit={event => { event.preventDefault(); submit(); }}>
      {needsText ? <div className="form-fields"><label>{t('Название пункта')}
        <input autoFocus required maxLength={300} value={text} onChange={event => setText(event.target.value)}/>
      </label></div> : <>
        <p>{t(edit.kind === 'close' ? 'Завершить этот опрос?' : 'Удалить этот пункт?')}</p>
        {itemText && <p dir="auto">{itemText}</p>}
      </>}
    </form>
  </Modal>;
}

function ClosePoll({ pending, onAction }: { pending?: boolean; onAction: NonNullable<CardActions['onAction']> }) {
  const [confirm, setConfirm] = useState(false);
  return <>
    <button type="button" className="poll-close" aria-disabled={pending || undefined}
      onClick={() => { if (!pending) setConfirm(true); }}>{t(adminLabels.close)}</button>
    {confirm && <InteractiveAdminDialog edit={{ kind: 'close' }} pending={pending} onAction={onAction} onCancel={() => setConfirm(false)}/>}
  </>;
}

function PollOptions({ poll, onAction, pending }: { poll: PollSnapshot } & CardActions) {
  const vote = poll.status === 'open' && !poll.partial ? onAction : undefined;
  const tally = poll.tally;
  const counts = new Map(tally?.options.map(({ choiceId, votes }) => [choiceId, votes]));
  const winningCount = tally && poll.status === 'closed' ? Math.max(0, ...counts.values()) : 0;
  return <>
    <ul className="poll-answers friends-interactive-list">
      {poll.options.map(({ id, label }) => {
        const chosen = poll.own?.status === 'choice' && poll.own.choiceId === id;
        const votes = counts.get(id);
        const percent = tally && votes !== undefined ? Math.round(votes / Math.max(1, tally.votingProfiles) * 100) : null;
        const className = `poll-answer${chosen ? ' chosen' : ''}${winningCount > 0 && votes === winningCount ? ' winner' : ''}`;
        const content = <>
          {percent !== null && <span className="poll-progress" style={{ width: `${percent}%` }} aria-hidden="true"/>}
          <span className="poll-answer-label"><bdi>{label}</bdi></span>
          {percent !== null && <span className="poll-count">{votes} · {percent}%</span>}
          {chosen && (vote ? <span aria-hidden="true">✓</span> : <span role="img" aria-label={t('Ваш голос')}>✓</span>)}
        </>;
        if (!vote) return <li className={className} key={id}>{content}</li>;
        return <li key={id}>
          <button type="button" className={className} aria-pressed={chosen} aria-disabled={chosen || pending || undefined}
            onClick={() => { if (!chosen && !pending) vote({ kind: 'vote', choiceId: id }); }}>
            {content}
          </button>
        </li>;
      })}
    </ul>
    {vote && poll.status === 'open' && (poll.own?.status === 'choice' || poll.canClose) && <div className="friends-poll-actions">
      {poll.own?.status === 'choice' && <button type="button" className="poll-close" aria-disabled={pending || undefined}
        onClick={() => { if (!pending) vote({ kind: 'vote', choiceId: null }); }}>{t('Отозвать голос')}</button>}
      {poll.canClose && <ClosePoll pending={pending} onAction={vote}/>}
    </div>}
    {poll.own?.status === 'withdrawn' && <small className="poll-hint">{t('Ваш голос отозван.')}</small>}
    {poll.own?.status === 'conflict' && <small className="poll-hint">{t('Ваши голоса с разных устройств расходятся.')}</small>}
    {tally && <div className="poll-footer">
      <span>{t('Участников: {0}', tally.votingProfiles)}</span>
      {tally.conflictingProfiles > 0 && <span>{t('Участников с конфликтом голосов: {0}', tally.conflictingProfiles)}</span>}
    </div>}
    {poll.partial && poll.status === 'open' && <p className="poll-hint" role="status">{t(incompleteHistory)}</p>}
  </>;
}

function ChecklistItems({ checklist, onAction, pending }: { checklist: ChecklistSnapshot } & CardActions) {
  const mark = checklist.partial ? undefined : onAction;
  const editAction = checklist.canEdit ? mark : undefined;
  const [edit, setEdit] = useState<ChecklistEdit | null>(null);
  const editItem = edit && 'itemId' in edit ? checklist.items.find(item => item.id === edit.itemId) : null;
  const editing = !!(editAction && edit && (edit.kind === 'add' || editItem));
  useEffect(() => { if (edit && !editing) setEdit(null); }, [edit, editing]);
  const labelId = useId();
  return <>
    {checklist.items.length === 0 && <p>{t('В списке пока нет пунктов.')}</p>}
    <ul className="friends-interactive-list">
      {checklist.items.map((item, index) => <li key={item.id}>
        <label className="checklist-item" data-checked={item.mark === 'checked'}>
          <input type="checkbox" checked={item.mark === 'checked'} disabled={!mark || item.mark === 'conflict'}
            aria-disabled={mark && item.mark !== 'conflict' && pending ? true : undefined}
            onClick={event => { if (pending) event.preventDefault(); }}
            onChange={event => {
              if (!pending && item.mark !== 'conflict') mark?.({ kind: 'mark', itemId: item.id, checked: event.currentTarget.checked });
            }}
            ref={input => { if (input) input.indeterminate = item.mark === 'conflict'; }}/>
          <span id={`${labelId}-${index}`}>
            {item.label.status === 'value' ? <bdi>{item.label.text}</bdi> : <>
              <span>{t('Названия пункта расходятся.')}</span>
              {item.label.texts.map(text => <bdi className="friends-checklist-alternative" key={text}>{text}</bdi>)}
            </>}
            {item.mark === 'conflict' && <small className="friends-checklist-alternative">{t('Отметки пункта расходятся.')}</small>}
          </span>
        </label>
        {mark && item.mark === 'conflict' && <div className="friends-checklist-resolve" role="group" aria-labelledby={`${labelId}-${index}`}>
          <button type="button" className="poll-close" aria-disabled={pending || undefined}
            onClick={() => { if (!pending) mark({ kind: 'mark', itemId: item.id, checked: true }); }}>{t('Отметить пункт')}</button>
          <button type="button" className="poll-close" aria-disabled={pending || undefined}
            onClick={() => { if (!pending) mark({ kind: 'mark', itemId: item.id, checked: false }); }}>{t('Снять отметку')}</button>
        </div>}
        {editAction && <div className="friends-checklist-resolve" role="group" aria-labelledby={`${labelId}-${index}`}>
          <button type="button" className="poll-close" aria-disabled={pending || undefined}
            onClick={() => { if (!pending) setEdit({ kind: 'rename', itemId: item.id }); }}>{t(adminLabels.rename)}</button>
          <button type="button" className="poll-close" aria-disabled={pending || undefined}
            onClick={() => { if (!pending) setEdit({ kind: 'remove', itemId: item.id }); }}>{t(adminLabels.remove)}</button>
        </div>}
      </li>)}
    </ul>
    {editAction && <button type="button" className="poll-close" aria-disabled={pending || undefined}
      onClick={() => { if (!pending) setEdit({ kind: 'add' }); }}>{t(adminLabels.add)}</button>}
    {editing && edit && editAction && <InteractiveAdminDialog edit={edit} pending={pending} onAction={editAction}
      itemText={editItem?.label.status === 'value' ? editItem.label.text : undefined} onCancel={() => setEdit(null)}/>}
    {checklist.partial && <p role="status">{t(incompleteHistory)}</p>}
  </>;
}

export function FriendsInteractiveCard({ title, snapshot, onAction, pending }: {
  title: string; snapshot: FriendsInteractiveSnapshot;
} & CardActions) {
  const id = useId();
  const poll = snapshot.kind === 'poll';
  return <InteractiveCardRegion className={`${poll ? 'poll-card' : 'chat-checklist'} friends-interactive-card`} aria-labelledby={id}
    aria-busy={onAction && pending ? true : undefined}>
    <div className="friends-interactive-label">{t(poll ? 'Опрос' : 'Интерактивный список')}</div>
    <strong id={id} className={poll ? 'poll-question' : undefined} dir="auto" tabIndex={-1}>{title}</strong>
    {snapshot.status === 'open' || snapshot.status === 'closed' ? <>
      <div className="friends-interactive-status">{t(snapshot.status === 'closed' ? 'Опрос завершен' : 'Опрос открыт')}</div>
      <PollOptions poll={snapshot} onAction={onAction} pending={pending}/>
    </> : snapshot.status === 'ready' ? <ChecklistItems checklist={snapshot} onAction={onAction} pending={pending}/> :
      <p className="friends-interactive-status" role="status">{t(pendingLabels[snapshot.status])}</p>}
  </InteractiveCardRegion>;
}

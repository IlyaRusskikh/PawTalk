import { Component, createRef, useId } from 'react';
import type { ComponentPropsWithoutRef } from 'react';
import { t } from './i18n';

type IncompleteSnapshot = { status: 'pending' | 'history-conflict' | 'capacity-incomplete' };
type PollSnapshot = {
  options: readonly { id: string; label: string }[];
  own?: { status: 'choice'; choiceId: string } | { status: 'withdrawn' | 'conflict' };
  tally?: { options: readonly { choiceId: string; votes: number }[]; votingProfiles: number; conflictingProfiles: number };
} & ({ status: 'open'; partial?: true } | { status: 'closed'; partial?: never });
type ChecklistSnapshot = {
  status: 'ready';
  items: readonly {
    id: string;
    label: { status: 'value'; text: string } | { status: 'conflict'; texts: readonly string[] };
    mark: 'checked' | 'unchecked' | 'conflict';
  }[];
  partial?: true;
};

// Protected timeline projection. The renderer receives only the viewer's own
// choice and counts authorized by the display policy, with no journal metadata.
export type FriendsInteractiveSnapshot =
  | ({ kind: 'poll' } & (PollSnapshot | IncompleteSnapshot | { status: 'closing-pending' }))
  | ({ kind: 'checklist' } & (ChecklistSnapshot | IncompleteSnapshot));

export type FriendsInteractiveAction =
  | { kind: 'vote'; choiceId: string | null }
  | { kind: 'mark'; itemId: string; checked: boolean };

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
    {vote && poll.own?.status === 'choice' && <button type="button" className="poll-close" aria-disabled={pending || undefined}
      onClick={() => { if (!pending) vote({ kind: 'vote', choiceId: null }); }}>{t('Отозвать голос')}</button>}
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
      </li>)}
    </ul>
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

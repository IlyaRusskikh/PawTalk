import { useId } from 'react';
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

const incompleteHistory = 'Часть событий ещё не получена.';
const pendingLabels = {
  pending: incompleteHistory,
  'closing-pending': 'Закрытие получено. Не хватает событий для итога.',
  'history-conflict': 'Обнаружены противоречивые события.',
  'capacity-incomplete': 'История неполная. Достигнут лимит хранения.',
} as const;

function PollOptions({ poll }: { poll: PollSnapshot }) {
  const tally = poll.tally;
  const counts = new Map(tally?.options.map(({ choiceId, votes }) => [choiceId, votes]));
  const winningCount = tally && poll.status === 'closed' ? Math.max(0, ...counts.values()) : 0;
  return <>
    <ul className="poll-answers friends-interactive-list">
      {poll.options.map(({ id, label }) => {
        const chosen = poll.own?.status === 'choice' && poll.own.choiceId === id;
        const votes = counts.get(id);
        const percent = tally && votes !== undefined ? Math.round(votes / Math.max(1, tally.votingProfiles) * 100) : null;
        return <li className={`poll-answer${chosen ? ' chosen' : ''}${winningCount > 0 && votes === winningCount ? ' winner' : ''}`} key={id}>
          {percent !== null && <span className="poll-progress" style={{ width: `${percent}%` }} aria-hidden="true"/>}
          <span className="poll-answer-label"><bdi>{label}</bdi></span>
          {percent !== null && <span className="poll-count">{votes} · {percent}%</span>}
          {chosen && <span role="img" aria-label={t('Ваш голос')}>✓</span>}
        </li>;
      })}
    </ul>
    {poll.own?.status === 'withdrawn' && <small className="poll-hint">{t('Ваш голос отозван.')}</small>}
    {poll.own?.status === 'conflict' && <small className="poll-hint">{t('Ваши голоса с разных устройств расходятся.')}</small>}
    {tally && <div className="poll-footer">
      <span>{t('Участников: {0}', tally.votingProfiles)}</span>
      {tally.conflictingProfiles > 0 && <span>{t('Участников с конфликтом голосов: {0}', tally.conflictingProfiles)}</span>}
    </div>}
    {poll.partial && poll.status === 'open' && <p className="poll-hint" role="status">{t(incompleteHistory)}</p>}
  </>;
}

function ChecklistItems({ checklist }: { checklist: ChecklistSnapshot }) {
  return <>
    {checklist.items.length === 0 && <p>{t('В списке пока нет пунктов.')}</p>}
    <ul className="friends-interactive-list">
      {checklist.items.map(item => <li key={item.id}>
        <label className="checklist-item" data-checked={item.mark === 'checked'}>
          <input type="checkbox" checked={item.mark === 'checked'} disabled ref={input => {
            if (input) input.indeterminate = item.mark === 'conflict';
          }}/>
          <span>
            {item.label.status === 'value' ? <bdi>{item.label.text}</bdi> : <>
              <span>{t('Названия пункта расходятся.')}</span>
              {item.label.texts.map(text => <bdi className="friends-checklist-alternative" key={text}>{text}</bdi>)}
            </>}
            {item.mark === 'conflict' && <small className="friends-checklist-alternative">{t('Отметки пункта расходятся.')}</small>}
          </span>
        </label>
      </li>)}
    </ul>
    {checklist.partial && <p role="status">{t(incompleteHistory)}</p>}
  </>;
}

export function FriendsInteractiveCard({ title, snapshot }: { title: string; snapshot: FriendsInteractiveSnapshot }) {
  const id = useId();
  const poll = snapshot.kind === 'poll';
  return <section className={`${poll ? 'poll-card' : 'chat-checklist'} friends-interactive-card`} aria-labelledby={id}>
    <div className="friends-interactive-label">{t(poll ? 'Опрос' : 'Интерактивный список')}</div>
    <strong id={id} className={poll ? 'poll-question' : undefined} dir="auto">{title}</strong>
    {snapshot.status === 'open' || snapshot.status === 'closed' ? <>
      <div className="friends-interactive-status">{t(snapshot.status === 'closed' ? 'Опрос завершен' : 'Опрос открыт')}</div>
      <PollOptions poll={snapshot}/>
    </> : snapshot.status === 'ready' ? <ChecklistItems checklist={snapshot}/> :
      <p className="friends-interactive-status" role="status">{t(pendingLabels[snapshot.status])}</p>}
  </section>;
}

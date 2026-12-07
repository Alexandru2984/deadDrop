import { t } from './i18n.js';

const EMOJI = ['🐢', '🍋', '🐘', '🍉', '🍇', '🐝', '🌵', '🚲', '🎈', '🌙', '🎁', '🍓'];

export function bindSafetyPractice() {
  const practice = document.querySelector('#safety-practice');
  const own = practice.querySelector('#practice-own');
  const peer = practice.querySelector('#practice-peer');
  const feedback = practice.querySelector('#practice-feedback');
  let matches;

  function showExample() {
    const random = crypto.getRandomValues(new Uint8Array(8));
    const code = Array.from(random.subarray(0, 6), (n) => n % EMOJI.length);
    const other = [...code];
    matches = random[6] % 2 === 0;
    if (!matches) {
      const position = random[7] % other.length;
      other[position] = (other[position] + 1) % EMOJI.length;
    }
    own.textContent = code.map((n) => EMOJI[n]).join(' ');
    peer.textContent = other.map((n) => EMOJI[n]).join(' ');
    delete feedback.dataset.i18n;
    feedback.textContent = '';
  }

  function answer(agree) {
    const key = agree !== matches
      ? 'practice.tryAgain'
      : matches ? 'practice.confirm' : 'practice.reject';
    feedback.dataset.i18n = key;
    feedback.textContent = t(key);
  }

  practice.addEventListener('toggle', () => {
    if (practice.open && matches === undefined) showExample();
  });
  practice.querySelector('#practice-match').addEventListener('click', () => answer(true));
  practice.querySelector('#practice-differ').addEventListener('click', () => answer(false));
  practice.querySelector('#practice-next').addEventListener('click', showExample);
}

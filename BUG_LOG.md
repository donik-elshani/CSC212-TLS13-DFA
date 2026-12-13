# Bug Log

## Bug 1 - Incomplete DFA transition function
**How it was found:** Final edge-case testing and the Model Correctness Checklist showed that the original transition dictionary listed only the expected TLS message at each state. Invalid messages were handled by an `else` branch, so the formal transition table itself was not total.

**Why it mattered:** A DFA must have exactly one transition for every state/input-symbol pair.

**Fix:** The implementation now builds a total transition function for every state and every symbol in the alphabet. Any illegal message goes to `q_trap`, and `q_trap` loops to itself on every alphabet symbol.

## Bug 2 - Validation stopped immediately after the first illegal event
**How it was found:** While preparing the required state trace for the data run, the original validator used `break` as soon as an invalid transition occurred.

**Why it mattered:** Stopping early made it impossible to show the complete behavior of the dead/trap state over the rest of an input sequence.

**Fix:** The validator now processes the entire sequence. Once `q_trap` is entered, every later alphabet symbol keeps the DFA in `q_trap`. A `trace()` method records the state after every event.

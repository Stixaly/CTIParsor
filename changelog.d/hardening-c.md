- **Lists and names quoted in prompts are data.** The lists made from the report or from an earlier answer
  are enclosed between marker lines, like the report itself, and a quoted name stays on its line. The page
  text given with a figure is prepared the same way. Prompts change, so the prompt fingerprint and the figure
  prompt version change: earlier scores describe the earlier prompts.
- **A technique nobody checked goes to review.** With `TTP_MODE=verify`, a technique whose check failed, could
  not be read or gave no single verdict is held for review; it used to be exported.
- **Only ATT&CK and CAPEC ids become references.** An id written any other way is dropped, and the technique
  keeps its name.

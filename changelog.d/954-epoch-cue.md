- **A link is marked as past only when its quote gives a time (#954).** The model gave `x_assertion_epoch=past` to any
  verb in the past tense, and the description then said "the report places it in the past". The mark now needs a year
  or a word such as "previously" in the quoted sentence; without one, the link ships as current. On five archived runs
  this removes 105 wrong marks and 9 right ones, out of 270 compared; 128 wrong ones stay, because the year in the
  sentence is often that of something else.

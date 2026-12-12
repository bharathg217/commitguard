## What changed

## How it was tested

## Guarantee checklist
- [ ] No new tool, client method or HTTP route can set owner, due date, status or title
- [ ] The server still doesn't load `review.py`
- [ ] `make check` passes (safety eval at 100%)
- [ ] A regression test fails without this change (for fixes)

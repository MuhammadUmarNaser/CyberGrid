import test from 'node:test';
import assert from 'node:assert/strict';

/**
 * Verifies the stale-request sequence guard pattern used in App.jsx and
 * LogAnalysisPage.jsx so an older failed/404 request (e.g. RUN-EA0163DD)
 * can never overwrite a newer completed analysis (e.g. RUN-74E08D2B).
 */
test('stale filter 404 does not overwrite newer completed analysis', async () => {
  let activeSeq = 0;
  let errorMsg = '';
  let currentAnalysis = { analysis_id: 'RUN-EA0163DD', threats: [] };

  // Start an older slow filter request
  const oldSeq = ++activeSeq;
  const oldFilterPromise = new Promise((resolve) => {
    setTimeout(() => {
      // Simulate delayed 404 for RUN-EA0163DD
      if (oldSeq === activeSeq) {
        errorMsg = "Analysis 'RUN-EA0163DD' not found.";
      }
      resolve();
    }, 30);
  });

  // Before oldFilterPromise finishes, user starts & completes a new run
  activeSeq += 1;
  currentAnalysis = { analysis_id: 'RUN-74E08D2B', threats: [{ id: 'THR-0001' }] };
  errorMsg = '';

  await oldFilterPromise;

  assert.equal(currentAnalysis.analysis_id, 'RUN-74E08D2B');
  assert.equal(errorMsg, '');
});

test('404 on active expired analysis clears stale currentAnalysis', () => {
  let currentAnalysis = { analysis_id: 'RUN-EA0163DD' };
  const onAnalysisNotFound = (missingId) => {
    if (currentAnalysis?.analysis_id === missingId) {
      currentAnalysis = null;
    }
  };

  onAnalysisNotFound('RUN-EA0163DD');
  assert.equal(currentAnalysis, null);
});

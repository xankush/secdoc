/**
 * classifier.js — AI document classifier based on ADRDE project training data.
 *
 * Modified to integrate an asynchronous API call to localhost:5000/predict.
 */

'use strict';

// ── Keywords extracted from ADRDE merged_professional_dataset.csv ─────────────
const TIER_KEYWORDS = {
  TOP_SECRET: [
    'defense','classified','intelligence','national security','threats','highly sensitive',
    'zero vulnerability','zero-day','exploit','clandestine','covert','black ops',
    'nuclear','missile','blueprint','schematic','weapon','warhead','payload',
    'encryption key','master key','root credentials','admin password','private key',
    'top secret','eyes only','need to know','compartmented','special access',
    'adrde','drdo','isro','defence research','military','strategic',
  ],
  SECRET: [
    'launch strategy','business strategy','vulnerability assessment','cybersecurity',
    'merger','acquisition','pending final','market analysis','competitive intelligence',
    'trade secret','proprietary','nda','non-disclosure','confidential agreement',
    'source code','algorithm','patent','intellectual property','prototype',
    'budget forecast','revenue projection','investor','series b','series c','term sheet',
    'attack surface','penetration test','pentest','red team','exploit chain',
    'secret','highly confidential','restricted access','need-to-know',
  ],
  CONFIDENTIAL: [
    'financial report','employee confidential','client onboarding','personal details',
    'quarterly','audit findings','before public disclosure','salary band',
    'performance review','appraisal','offer letter','hr document','payroll',
    'contract','legal agreement','court order','subpoena','litigation',
    'medical','health record','background check','credit report','bank statement',
    'confidential','sensitive','private','restricted distribution',
  ],
  RESTRICTED: [
    'internal','basic support','documentation','troubleshooting','meeting notes',
    'process improvements','memo','weekly team','staff update','announcement',
    'notice','circular','schedule','calendar','agenda','minutes',
    'policy update','procedure','guideline','handbook','sop',
    'internal use only','not for distribution','company internal',
  ],
};

const EXT_RISK = {
  'key': 2.5, 'pem': 2.5, 'p12': 2.5, 'pfx': 2.5, 'crt': 2.0,
  'sql': 1.8, 'db': 1.8, 'bak': 1.8, 'dump': 1.8,
  'xlsx': 1.4, 'csv': 1.3, 'pdf': 1.2,
  'docx': 1.1, 'doc': 1.1, 'pptx': 1.1,
  'txt': 1.0, 'md': 1.0,
};

const FOLDER_SIGNALS = {
  TOP_SECRET:   ['classified','secret','eyes only','level4','ts','topsecret'],
  SECRET:       ['secret','strategy','research','rd','r&d','finance','budget','legal'],
  CONFIDENTIAL: ['confidential','hr','human resources','payroll','personal','contracts'],
  RESTRICTED:   ['internal','staff','employees','notices','circulars','policies'],
};

function normalize(text) {
  return text.toLowerCase().replace(/[^a-z0-9\s]/g, ' ').replace(/\s+/g, ' ').trim();
}

function scoreText(text) {
  const scores = { TOP_SECRET: 0, SECRET: 0, CONFIDENTIAL: 0, RESTRICTED: 0 };

  for (const [tier, keywords] of Object.entries(TIER_KEYWORDS)) {
    for (const kw of keywords) {
      if (text.includes(kw)) {
        scores[tier] += kw.split(' ').length > 1 ? 2 : 1;
      }
    }
  }

  const best = Object.entries(scores).sort((a, b) => b[1] - a[1])[0];
  const total = Object.values(scores).reduce((a, b) => a + b, 0) || 1;
  const matched = Object.entries(TIER_KEYWORDS[best[0]])
    .filter(([_, kw]) => text.includes(TIER_KEYWORDS[best[0]][_]))
    .map(i => TIER_KEYWORDS[best[0]][i]).filter(Boolean);

  return {
    tier: best[0],
    score: best[1],
    confidence: Math.min(best[1] / total, 1),
    matched: matched.slice(0, 3),
  };
}

/**
 * Main classify function (Updated to ASYNC)
 * Sends a POST request with the folder path to the local ML model service.
 */
async function classify(filename, folder = '') {
  
  
  // ── New API Integration ──────────────────────────────────────────────────
  let apiPrediction = null;
  try {
    const response = await fetch('http://localhost:5000/predict', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ file_path: folder })
    });

    if (response.ok) {
      apiPrediction = await response.json();
      console.log('API Prediction Result:', apiPrediction, 'for filename:', filename);
      // Optional: If your backend returns the final tier directly, you can map it here.
      // e.g., if (apiPrediction.prediction) folderTier = apiPrediction.prediction;
    } else {
      console.warn(`API returned status code: ${response.status}`);
    }
  } catch (error) {
    // Gracefully handle network errors so the app doesn't crash if Python is down
    console.error('Failed to connect to local prediction API:', error.message);
  }
  // ──────────────────────────────────────────────────────────────────────────

  const ext      = filename.split('.').pop().toLowerCase();
  const stem     = filename.replace(/\.[^.]+$/, '');
  const combined = normalize([stem, folder].join(' '));

  // 1. Folder path tier signal
  let folderTier = null;
  const folderLower = folder.toLowerCase();
  for (const [tier, signals] of Object.entries(FOLDER_SIGNALS)) {
    if (signals.some(s => folderLower.includes(s))) {
      folderTier = tier;
      break; 
    }
  }

  // 2. Keyword score on filename + folder
  const result = scoreText(combined);

  // 3. Extension risk bump
  const extMult = EXT_RISK[ext] || 1.0;

  // 4. Merge: take highest between keyword result and folder signal
  const tierRank = { RESTRICTED: 0, CONFIDENTIAL: 1, SECRET: 2, TOP_SECRET: 3 };
  let finalTier = result.tier;
  if (folderTier && tierRank[folderTier] > tierRank[finalTier]) {
    finalTier = folderTier;
  }

  // 5. Extension risk can bump up one level
  if (extMult >= 2.0 && tierRank[finalTier] < 3) {
    const tiers = Object.keys(tierRank);
    finalTier = tiers[Math.min(tierRank[finalTier] + 1, 3)];
  }

  // 6. Default: unknown filenames → CONFIDENTIAL
  const confidence = result.score === 0
    ? 0.0
    : Math.min(result.confidence * extMult, 1.0);

  const method = result.score > 0 ? 'adrde_keyword' : folderTier ? 'folder_signal' : 'default_fallback';

  return {
    tier: result.score === 0 && !folderTier ? 'CONFIDENTIAL' : apiPrediction?.prediction || finalTier,
    confidence: parseFloat(confidence.toFixed(2)),
    method,
    matched_keyword: result.matched?.[0] || null,
    api_raw_response: apiPrediction // Attaching the API result for reference/debugging
  };
}

/**
 * Batch classify an array of objects (Updated to ASYNC via Promise.all)
 */
async function classifyBatch(files) {
  return Promise.all(
    files.map(async (f) => {
      const classification = await classify(f.filename, f.folder);
      return { ...f, ...classification };
    })
  );
}

module.exports = { classify, classifyBatch };
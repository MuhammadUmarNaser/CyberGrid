
import axios from 'axios';

const API_URL_STORAGE_KEY = 'cybergrid_api_base_url';

const envApiUrl = (import.meta.env.VITE_API_URL || '')
  .trim()
  .replace(/\/+$/, '');

function normalizeApiUrl(url) {
  const cleaned = String(url || '').trim().replace(/\/+$/, '');

  if (!cleaned) return '/api';

  return cleaned.endsWith('/api') ? cleaned : `${cleaned}/api`;
}

export function getConfiguredApiBaseUrl() {
  try {
    const saved = window.localStorage.getItem(API_URL_STORAGE_KEY);

    if (
      saved &&
      saved !== '/api' &&
      (saved.startsWith('/') ||
        saved.startsWith('http://') ||
        saved.startsWith('https://'))
    ) {
      return normalizeApiUrl(saved);
    }
  } catch {
    // Ignore local storage access restrictions.
  }

  return envApiUrl ? normalizeApiUrl(envApiUrl) : '/api';
}

export function setConfiguredApiBaseUrl(url) {
  const cleaned = normalizeApiUrl(url);

  if (
    !cleaned.startsWith('/') &&
    !cleaned.startsWith('http://') &&
    !cleaned.startsWith('https://')
  ) {
    throw new Error(
      'API URL must start with "/", "http://", or "https://".'
    );
  }

  window.localStorage.setItem(API_URL_STORAGE_KEY, cleaned);
  api.defaults.baseURL = cleaned;

  return cleaned;
}

const api = axios.create({
  baseURL: getConfiguredApiBaseUrl(),
  timeout: 180000,
});

// HEALTH AND SYSTEM INFORMATION

export const fetchHealth = async () => {
  const { data } = await api.get('/health');
  return data;
};

export const fetchSystemInfo = async () => {
  const { data } = await api.get('/system/info');
  return data;
};

// DASHBOARD

export const fetchDashboardSummary = async (lightweight = false) => {
  const { data } = await api.get('/dashboard/summary', {
    params: lightweight ? { lightweight: 'true' } : undefined,
  });

  return data;
};

export const fetchOverview = async () => {
  const { data } = await api.get('/dashboard/summary');
  return data;
};

// DATASETS

export const fetchDatasets = async () => {
  const { data } = await api.get('/datasets');
  return data.datasets;
};

export const uploadDatasetFile = async (file, onProgress) => {
  const formData = new FormData();
  formData.append('file', file);

  const { data } = await api.post('/datasets/upload', formData, {
    headers: {
      'Content-Type': 'multipart/form-data',
    },
    onUploadProgress: (evt) => {
      if (evt.total && onProgress) {
        onProgress(Math.round((evt.loaded / evt.total) * 100));
      }
    },
  });

  return data.dataset;
};

export const generateSampleDataset = async ({
  format = 'csv',
  records = 2400,
}) => {
  const { data } = await api.post('/datasets/generate-sample', {
    format,
    records,
  });

  return data.dataset;
};

// ANALYSIS

export const runAnalysis = async ({
  datasetId,
  mode = 'sequential',
  workers = 4,
  rules,
}) => {
  if (mode === 'multiprocessing') {
    const { data } = await api.post('/analysis/parallel', {
      dataset_id: datasetId,
      workers,
      rules,
    });

    return data.analysis;
  }

  if (mode === 'distributed') {
    const { data } = await api.post('/analysis/distributed', {
      dataset_id: datasetId,
      workers,
      rules,
    });

    return data.analysis;
  }

  if (mode === 'mpi') {
    const { data } = await api.post('/analysis/mpi', {
      dataset_id: datasetId,
      ranks: workers,
      rules,
    });

    return data.analysis;
  }

  const { data } = await api.post('/analysis/sequential', {
    dataset_id: datasetId,
    rules,
  });

  return data.analysis;
};

// BENCHMARKING

export const runBenchmark = async ({
  datasetId,
  mpWorkers = [2, 4, 6],
  socketWorkers = 4,
  includeSocket = true,
  includeMpi = true,
  mpiRanks = 4,
  rules,
}) => {
  const { data } = await api.post('/benchmark/run', {
    dataset_id: datasetId,
    mp_workers: mpWorkers,
    socket_workers: socketWorkers,
    include_socket: includeSocket,
    include_mpi: includeMpi,
    mpi_ranks: mpiRanks,
    rules,
  });

  return data.benchmark;
};

// DISTRIBUTED WORKERS

export const fetchWorkersStatus = async () => {
  const { data } = await api.get('/workers/status');
  return data;
};

// PERFORMANCE MONITORING

export const fetchPerformance = async () => {
  const { data } = await api.get('/performance');
  return data;
};

export const fetchResourceMetrics = async () => {
  const { data } = await api.get('/performance/resources');
  return data;
};

export const runMLBenchmark = async (datasetId) => {
  const { data } = await api.post('/performance/ml-benchmark', {
    dataset_id: datasetId,
  });

  return data;
};

// ANALYSIS HISTORY

export const fetchAnalysisById = async (analysisId) => {
  const { data } = await api.get(
    `/analyses/${encodeURIComponent(analysisId)}`
  );

  return data.analysis;
};

export const fetchFilteredThreats = async (
  analysisId,
  params = {},
  signal
) => {
  const { data } = await api.get(
    `/analyses/${encodeURIComponent(analysisId)}/threats`,
    {
      params,
      signal,
    }
  );

  return data;
};

// THREAT INTELLIGENCE

export const fetchThreatsIntel = async (params = {}, signal) => {
  const { data } = await api.get('/threats', {
    params,
    signal,
  });

  return data;
};

// REPORTS

export const fetchReports = async () => {
  const { data } = await api.get('/reports');
  return data.reports;
};

export const fetchReportDetail = async (analysisId) => {
  const { data } = await api.get(`/reports/${analysisId}`);
  return data.report;
};

export const getReportCsvExportUrl = (
  analysisId,
  section = 'all'
) => {
  const base = api.defaults.baseURL || '/api';
  const encoded = encodeURIComponent(analysisId);

  if (section === 'zip') {
    return `${base}/reports/${encoded}/export.zip`;
  }

  return `${base}/reports/${encoded}/export?section=${encodeURIComponent(section)}`;
};

// SETTINGS

export const fetchSettings = async () => {
  const { data } = await api.get('/settings');
  return data;
};

export const updateSettings = async (payload) => {
  const { data } = await api.put('/settings', payload);
  return data;
};

// API ERROR HANDLING

export const extractApiError = (err) => {
  if (err?.response?.data?.error) {
    return err.response.data.error;
  }

  if (err?.message) {
    return err.message;
  }

  return 'Unexpected API error. Confirm Flask backend is running on port 5000.';
};

// CYBERGRID 2.0 — HYBRID ML ANALYSIS

export const fetchMLStatus = async () => {
  const { data } = await api.get('/ml/status');
  return data;
};

export const runMLAnalysis = async ({
  datasetId,
  contamination = 0.08,
}) => {
  const { data } = await api.post('/ml/analyze', {
    dataset_id: datasetId,
    contamination,
  });

  return data.ml_analysis;
};

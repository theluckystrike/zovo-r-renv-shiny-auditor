'use strict';
module.exports = {
  prefix: 'zovoRRenvShiny',
  triesKey: 'zovoRRenvShiny.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditRRenvShinyConfig', title: 'Audit R, renv and Shiny config', command: 'zovoRRenvShiny.auditRRenvShinyConfig' },
    { id: 'diffRRenvShinyConfig', title: 'Compare two R or renv configs', command: 'zovoRRenvShiny.diffRRenvShinyConfig' },
    { id: 'exportRRenvShinyInventory', title: 'Export R and renv config report', command: 'zovoRRenvShiny.exportRRenvShinyInventory' },
  ],
};

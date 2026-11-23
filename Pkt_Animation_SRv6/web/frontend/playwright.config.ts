import {defineConfig, devices} from '@playwright/test';
export default defineConfig({
  testDir:'./e2e', fullyParallel:false, workers:1, retries:0,
  reporter:[['list'],['html',{open:'never'}]],
  use:{baseURL:'http://127.0.0.1:4173', trace:'retain-on-failure', screenshot:'only-on-failure'},
  projects:[{name:'desktop',use:{...devices['Desktop Chrome'],viewport:{width:1440,height:1000}}},
    {name:'mobile',use:{...devices['Pixel 7']}}],
  webServer:{command:'npm run preview',url:'http://127.0.0.1:4173',reuseExistingServer:true,timeout:30000},
});

___TERMS_OF_SERVICE___

By creating or modifying this file you agree to Google Tag Manager's Community Template Gallery Developer Terms of Service available at https://developers.google.com/tag-manager/gallery-tos (or such other URL as Google may provide), as modified from time to time.


___INFO___

{
  "type": "TAG",
  "id": "cvt_temp_public_id",
  "version": 1,
  "securityGroups": [],
  "displayName": "TSI DPDP Consent (hosted widget and Google Consent Mode)",
  "categories": [
    "TAG_MANAGEMENT",
    "UTILITY"
  ],
  "brand": {
    "id": "brand_dummy",
    "displayName": "",
    "thumbnail": ""
  },
  "description": "Loads the TSI DPDP CMS consent widget and tells Google tags what the visitor chose, using the mapping the DPO saved in the CMS console. Fire it on the Consent Initialization - All Pages trigger.",
  "containerContexts": [
    "WEB"
  ]
}


___TEMPLATE_PARAMETERS___

[
  {
    "type": "TEXT",
    "name": "cmsUrl",
    "displayName": "CMS address",
    "simpleValueType": true,
    "valueValidators": [
      {
        "type": "NON_EMPTY"
      },
      {
        "type": "REGEX",
        "args": [
          "^https://[^/\\s]+/?$"
        ],
        "errorMessage": "Use the https address of the CMS, with no path, for example https://cms.example.com"
      }
    ],
    "help": "The https address of your TSI DPDP CMS. The console shows it on the Embed code step."
  },
  {
    "type": "TEXT",
    "name": "appId",
    "displayName": "App ID",
    "simpleValueType": true,
    "valueValidators": [
      {
        "type": "NON_EMPTY"
      },
      {
        "type": "REGEX",
        "args": [
          "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
        ],
        "errorMessage": "Paste the App ID from the console (it looks like 123e4567-e89b-12d3-a456-426614174000)."
      }
    ],
    "help": "The ID of this website's App, shown on the console's Embed code step."
  }
]


___SANDBOXED_JS_FOR_WEB_TEMPLATE___

const setDefaultConsentState = require('setDefaultConsentState');
const injectScript = require('injectScript');
const encodeUriComponent = require('encodeUriComponent');
const logToConsole = require('logToConsole');

// 1. Every Google consent type is denied before any other tag can run (this tag fires on Consent Initialization).
//    security_storage is strictly necessary, so it is granted.
setDefaultConsentState({
  ad_storage: 'denied',
  ad_user_data: 'denied',
  ad_personalization: 'denied',
  analytics_storage: 'denied',
  functionality_storage: 'denied',
  personalization_storage: 'denied',
  security_storage: 'granted',
  wait_for_update: 500
});

let base = data.cmsUrl;
if (base.charAt(base.length - 1) === '/') base = base.substring(0, base.length - 1);

const adapter = base + '/widget/v1/adapters/google.js?defaults=off';
const widget = base + '/widget/v1/consent.js?app_id=' + encodeUriComponent(data.appId);

// 2. The adapter first, so that it is listening before the widget reports the visitor's choices; then the widget.
//    The adapter sends Consent Mode updates and the dataLayer event dpdp_consent_update.
function failed() {
  logToConsole('TSI DPDP Consent: could not load a script from ' + base + '. Google tags stay denied.');
  data.gtmOnFailure();
}
injectScript(adapter, function () {
  injectScript(widget, data.gtmOnSuccess, failed, widget);
}, failed, adapter);


___WEB_PERMISSIONS___

[
  {
    "instance": {
      "key": {
        "publicId": "access_consent",
        "versionId": "1"
      },
      "param": [
        {
          "key": "consentTypes",
          "value": {
            "type": 2,
            "listItem": [
              {
                "type": 3,
                "mapKey": [
                  {
                    "type": 1,
                    "string": "consentType"
                  },
                  {
                    "type": 1,
                    "string": "read"
                  },
                  {
                    "type": 1,
                    "string": "write"
                  }
                ],
                "mapValue": [
                  {
                    "type": 1,
                    "string": "ad_storage"
                  },
                  {
                    "type": 8,
                    "boolean": false
                  },
                  {
                    "type": 8,
                    "boolean": true
                  }
                ]
              },
              {
                "type": 3,
                "mapKey": [
                  {
                    "type": 1,
                    "string": "consentType"
                  },
                  {
                    "type": 1,
                    "string": "read"
                  },
                  {
                    "type": 1,
                    "string": "write"
                  }
                ],
                "mapValue": [
                  {
                    "type": 1,
                    "string": "ad_user_data"
                  },
                  {
                    "type": 8,
                    "boolean": false
                  },
                  {
                    "type": 8,
                    "boolean": true
                  }
                ]
              },
              {
                "type": 3,
                "mapKey": [
                  {
                    "type": 1,
                    "string": "consentType"
                  },
                  {
                    "type": 1,
                    "string": "read"
                  },
                  {
                    "type": 1,
                    "string": "write"
                  }
                ],
                "mapValue": [
                  {
                    "type": 1,
                    "string": "ad_personalization"
                  },
                  {
                    "type": 8,
                    "boolean": false
                  },
                  {
                    "type": 8,
                    "boolean": true
                  }
                ]
              },
              {
                "type": 3,
                "mapKey": [
                  {
                    "type": 1,
                    "string": "consentType"
                  },
                  {
                    "type": 1,
                    "string": "read"
                  },
                  {
                    "type": 1,
                    "string": "write"
                  }
                ],
                "mapValue": [
                  {
                    "type": 1,
                    "string": "analytics_storage"
                  },
                  {
                    "type": 8,
                    "boolean": false
                  },
                  {
                    "type": 8,
                    "boolean": true
                  }
                ]
              },
              {
                "type": 3,
                "mapKey": [
                  {
                    "type": 1,
                    "string": "consentType"
                  },
                  {
                    "type": 1,
                    "string": "read"
                  },
                  {
                    "type": 1,
                    "string": "write"
                  }
                ],
                "mapValue": [
                  {
                    "type": 1,
                    "string": "functionality_storage"
                  },
                  {
                    "type": 8,
                    "boolean": false
                  },
                  {
                    "type": 8,
                    "boolean": true
                  }
                ]
              },
              {
                "type": 3,
                "mapKey": [
                  {
                    "type": 1,
                    "string": "consentType"
                  },
                  {
                    "type": 1,
                    "string": "read"
                  },
                  {
                    "type": 1,
                    "string": "write"
                  }
                ],
                "mapValue": [
                  {
                    "type": 1,
                    "string": "personalization_storage"
                  },
                  {
                    "type": 8,
                    "boolean": false
                  },
                  {
                    "type": 8,
                    "boolean": true
                  }
                ]
              },
              {
                "type": 3,
                "mapKey": [
                  {
                    "type": 1,
                    "string": "consentType"
                  },
                  {
                    "type": 1,
                    "string": "read"
                  },
                  {
                    "type": 1,
                    "string": "write"
                  }
                ],
                "mapValue": [
                  {
                    "type": 1,
                    "string": "security_storage"
                  },
                  {
                    "type": 8,
                    "boolean": false
                  },
                  {
                    "type": 8,
                    "boolean": true
                  }
                ]
              }
            ]
          }
        }
      ]
    },
    "clientAnnotations": {
      "isEditedByUser": true
    }
  },
  {
    "instance": {
      "key": {
        "publicId": "inject_script",
        "versionId": "1"
      },
      "param": [
        {
          "key": "urls",
          "value": {
            "type": 2,
            "listItem": [
              {
                "type": 1,
                "string": "https://*/widget/v1/adapters/google.js*"
              },
              {
                "type": 1,
                "string": "https://*/widget/v1/consent.js*"
              }
            ]
          }
        }
      ]
    },
    "clientAnnotations": {
      "isEditedByUser": true
    }
  },
  {
    "instance": {
      "key": {
        "publicId": "logging",
        "versionId": "1"
      },
      "param": [
        {
          "key": "environments",
          "value": {
            "type": 1,
            "string": "debug"
          }
        }
      ]
    },
    "clientAnnotations": {
      "isEditedByUser": true
    }
  }
]


___TESTS___

scenarios:
- name: Sets every type denied, then loads the adapter and the widget in that order
  code: |-
    const mockData = { cmsUrl: 'https://cms.example.com/', appId: '123e4567-e89b-12d3-a456-426614174000' };
    const loaded = [];
    mock('setDefaultConsentState', function (state) {
      assertThat(state.analytics_storage).isEqualTo('denied');
      assertThat(state.ad_storage).isEqualTo('denied');
      assertThat(state.security_storage).isEqualTo('granted');
    });
    mock('injectScript', function (url, onSuccess, onFailure) { loaded.push(url); onSuccess(); });
    runCode(mockData);
    assertThat(loaded[0]).isEqualTo('https://cms.example.com/widget/v1/adapters/google.js?defaults=off');
    assertThat(loaded[1]).isEqualTo('https://cms.example.com/widget/v1/consent.js?app_id=123e4567-e89b-12d3-a456-426614174000');
    assertApi('setDefaultConsentState').wasCalled();
    assertApi('gtmOnSuccess').wasCalled();
- name: Reports failure, and does not load the widget, if the adapter cannot be loaded
  code: |-
    const mockData = { cmsUrl: 'https://cms.example.com', appId: '123e4567-e89b-12d3-a456-426614174000' };
    const loaded = [];
    mock('injectScript', function (url, onSuccess, onFailure) { loaded.push(url); onFailure(); });
    runCode(mockData);
    assertThat(loaded.length).isEqualTo(1);
    assertThat(loaded[0]).isEqualTo('https://cms.example.com/widget/v1/adapters/google.js?defaults=off');
    assertApi('gtmOnFailure').wasCalled();
setup: ''



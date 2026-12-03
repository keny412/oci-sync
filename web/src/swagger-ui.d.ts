// SPDX-License-Identifier: Apache-2.0

declare module 'swagger-ui-dist/swagger-ui-es-bundle.js' {
  export default function SwaggerUI(options: {
    domNode: HTMLElement, url: string, validatorUrl: null, queryConfigEnabled: boolean, persistAuthorization: boolean
    deepLinking: boolean, docExpansion: 'none', defaultModelsExpandDepth: number, filter: boolean
  }): unknown
}

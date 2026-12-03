// SPDX-License-Identifier: Apache-2.0

import { useEffect, useRef } from 'react'
import SwaggerUI from 'swagger-ui-dist/swagger-ui-es-bundle.js'
import 'swagger-ui-dist/swagger-ui.css'
import { Page } from '@/components/app/common'
import { Button } from '@/components/ui/button'
import { Alert, Card } from '@/components/ui/surface'

const spec = '/api/v1/openapi.yaml'

/** Its own chunk, loaded only here. Swagger UI has its own React and styles. */
export default function ApiDocs() {
  const box = useRef<HTMLDivElement>(null)
  useEffect(() => {
    // A node of its own, because Swagger UI offers no way to unmount it.
    const node = document.createElement('div')
    box.current!.append(node)
    // Neither the validator nor a ?url= of somebody else's may be contacted.
    SwaggerUI({ domNode: node, url: spec, validatorUrl: null, queryConfigEnabled: false, persistAuthorization: false, deepLinking: false, docExpansion: 'none', defaultModelsExpandDepth: 0, filter: true })
    // It has its own name for the dark theme.
    const root = document.documentElement
    const follow = () => root.classList.toggle('dark-mode', root.classList.contains('dark'))
    const watch = new MutationObserver(follow)
    watch.observe(root, { attributeFilter: ['class'] })
    follow()
    return () => { watch.disconnect(); root.classList.remove('dark-mode'); node.remove() }
  }, [])
  return (
    <Page title="API" hint="Everything this interface does, it does with this API." action={<Button asChild variant="outline"><a href={spec} download="oci-sync-openapi.yaml">Download the specification</a></Button>}>
      <Alert tone="warn">“Try it out” sends real requests, as you. Authorize with an API token to make them as its owner instead.</Alert>
      <Card className="overflow-x-auto p-2"><div ref={box} /></Card>
    </Page>
  )
}

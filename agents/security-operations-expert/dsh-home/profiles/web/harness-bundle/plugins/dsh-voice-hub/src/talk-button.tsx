import * as React from 'react'
import { createTalkButton } from './talk-button-runtime.mjs'
import { speakDshTurn, type TalkBinding } from './talk-reply.ts'

export const TalkButton = createTalkButton<TalkBinding, React.ReactElement>(React, speakDshTurn)
export type { TalkMicControls, TalkStatusView } from './talk-button-runtime.mjs'

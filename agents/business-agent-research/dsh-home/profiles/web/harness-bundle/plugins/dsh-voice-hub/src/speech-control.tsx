import * as React from 'react'
import { createSpeechControls } from './speech-control-runtime.mjs'

export const { SpeechControl, AutoSummaryIcon, ReplySpeechIcon } = createSpeechControls<React.ReactNode, React.ReactElement>(React)

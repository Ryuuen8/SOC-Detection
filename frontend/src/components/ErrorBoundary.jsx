import {Component} from 'react'

export default class ErrorBoundary extends Component{
 constructor(props){super(props);this.state={failed:false}}
 static getDerivedStateFromError(){return {failed:true}}
 componentDidCatch(error,info){console.error('SignalScope UI rendering failed',error,info.componentStack)}
 render(){
  if(this.state.failed)return <main className="error-boundary" role="alert"><h1>SignalScope could not render this view</h1><p>Reload the page. If the problem continues, contact your SignalScope administrator.</p><button className="button primary" onClick={()=>window.location.reload()}>Reload</button></main>
  return this.props.children
 }
}

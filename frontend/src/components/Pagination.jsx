export default function Pagination({page,pageSize,total,onPage}){
 const pages=Math.max(1,Math.ceil(total/pageSize))
 return <div className="pagination"><span>Showing {total?`${(page-1)*pageSize+1}–${Math.min(page*pageSize,total)} of ${total}`:'0 results'}</span><div><button disabled={page<=1} onClick={()=>onPage(page-1)}>← Previous</button><b>Page {page} of {pages}</b><button disabled={page>=pages} onClick={()=>onPage(page+1)}>Next →</button></div></div>
}

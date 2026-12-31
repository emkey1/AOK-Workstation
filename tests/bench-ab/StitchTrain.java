import java.util.*; import java.util.stream.*;
// What HotSpot's C2 makes of everyday Java: one of the profiles jit/guest-arm64/stitch.tab is
// trained on, and a timing of its own (docs/gadget_stitching_plan.md, "Java"). Prints each
// part's best time in microseconds over the rounds given (12).
public class StitchTrain {
  static long rt(Runnable r){long t=System.nanoTime();r.run();return (System.nanoTime()-t)/1000;}
  interface Shape{double area();} record Sq(double s) implements Shape{public double area(){return s*s;}} record Ci(double r) implements Shape{public double area(){return 3.14159*r*r;}} record Re(double a,double b) implements Shape{public double area(){return a*b;}}
  static volatile Object sink;
  static void strings(){StringBuilder b=new StringBuilder();for(int i=0;i<60000;i++){b.append("item").append(i*31%977).append(',');}String s=b.toString();int c=0;for(String p:s.split(",")){if(p.endsWith("7"))c++;}sink=c+s.toUpperCase().indexOf("ITEM976");}
  static void sort(){Random r=new Random(3);int[] a=new int[150000];for(int i=0;i<a.length;i++)a[i]=r.nextInt();Arrays.sort(a);Integer[] o=new Integer[40000];for(int i=0;i<o.length;i++)o[i]=r.nextInt();Arrays.sort(o,Comparator.reverseOrder());sink=a[5]+o[5];}
  static void maps(){TreeMap<String,Integer> t=new TreeMap<>();Random r=new Random(5);for(int i=0;i<20000;i++)t.merge("k"+r.nextInt(5000),1,Integer::sum);long s=0;for(var e:t.entrySet())s+=e.getValue()*e.getKey().length();LinkedHashMap<Long,long[]> h=new LinkedHashMap<>();for(long i=0;i<60000;i++)h.computeIfAbsent(i*i%7919,k->new long[2])[0]+=i;sink=s+h.size();}
  static void virt(){Shape[] a=new Shape[4000];Random r=new Random(7);for(int i=0;i<a.length;i++)a[i]=switch(r.nextInt(3)){case 0->new Sq(i);case 1->new Ci(i);default->new Re(i,2);};double s=0;for(int k=0;k<200;k++)for(Shape x:a)s+=x.area();sink=s;}
  static void mat(){int n=90;double[][] a=new double[n][n],b=new double[n][n],c=new double[n][n];for(int i=0;i<n;i++)for(int j=0;j<n;j++){a[i][j]=i+j;b[i][j]=i-j;}for(int i=0;i<n;i++)for(int j=0;j<n;j++){double s=0;for(int k=0;k<n;k++)s+=a[i][k]*b[k][j];c[i][j]=s;}sink=c;}
  static void bits(){long[] w=new long[4096];long x=88172645463325252L;for(int q=0;q<60;q++)for(int i=0;i<w.length;i++){x^=x<<13;x^=x>>>7;x^=x<<17;w[i]=w[i]*31+(x&0xffff)+Long.bitCount(x);}int p=0;for(int i=2;i<60000;i++){boolean ok=true;for(int d=2;d*d<=i;d++)if(i%d==0){ok=false;break;}if(ok)p++;}sink=w[9]+p;}
  static void streams(){sink=IntStream.range(0,80000).filter(i->i%3==0).mapToObj(i->"s"+i%500).collect(Collectors.groupingBy(s->s.length(),Collectors.counting()));sink=Stream.iterate(1L,i->i*3%100003).limit(60000).map(i->i+1).reduce(0L,Long::sum);}
  static void alloc(){ArrayDeque<int[]> q=new ArrayDeque<>();for(int i=0;i<200000;i++){q.addLast(new int[]{i,i*2,i^5});if(q.size()>500)q.removeFirst();}int s=0;for(int[] a:q)s+=a[2];sink=s;byte[] d=new byte[300000];for(int k=0;k<5;k++){int h=0;for(int i=0;i<d.length;i++){d[i]+=(byte)(i>>3);h=h*31+d[i];}sink=h;}}
  public static void main(String[] a){int n=a.length>0?Integer.parseInt(a[0]):12;String[] N={"strings","sort","maps","virt","mat","bits","streams","alloc"};Runnable[] R={StitchTrain::strings,StitchTrain::sort,StitchTrain::maps,StitchTrain::virt,StitchTrain::mat,StitchTrain::bits,StitchTrain::streams,StitchTrain::alloc};
    long[] m=new long[N.length];Arrays.fill(m,1<<30);for(int q=0;q<n;q++)for(int i=0;i<N.length;i++)m[i]=Math.min(m[i],rt(R[i]));for(int i=0;i<N.length;i++)System.out.println(N[i]+" "+m[i]);}
}

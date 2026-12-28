{-# LANGUAGE ScopedTypeVariables #-}
module Main where
import qualified Data.Map as M
import Control.Exception
import Data.List (sortBy, foldl')
import Control.Concurrent
import Text.Printf
data Tree a = Leaf | Node (Tree a) a (Tree a)
insert :: Ord a => Tree a -> a -> Tree a
insert Leaf x = Node Leaf x Leaf
insert t@(Node l y r) x | x < y = Node (insert l x) y r | x > y = Node l y (insert r x) | otherwise = t
instance Foldable Tree where { foldr _ z Leaf = z; foldr f z (Node l x r) = foldr f (f x (foldr f z r)) l }
class Shape s where { area :: s -> Double }
newtype Sq = Sq Double; newtype Circle = Circle Double
instance Shape Sq where area (Sq s) = s * s
instance Shape Circle where area (Circle r) = pi * r * r
primes :: [Int]
primes = sieve [2..] where sieve (p:xs) = p : sieve [x | x <- xs, x `mod` p /= 0]; sieve [] = []
main :: IO ()
main = do
  print (sum (foldl' insert Leaf [(i * 7919) `mod` 10007 | i <- [0 .. 1999 :: Int]]))
  print (product [1 .. 40 :: Integer])
  printf "%.4f %.4f\n" (area (Sq 2)) (area (Circle 1.5))
  print (M.toList (M.fromListWith (+) [(w, 1 :: Int) | w <- words "a b a c b a"]))
  r <- try (evaluate (1 `div` (0 :: Int))); case r of { Left (e :: ArithException) -> putStrLn ("caught " ++ show e); Right n -> print n }
  v <- newEmptyMVar; mapM_ (\i -> forkIO (putMVar v (i * i))) [1 .. 5 :: Int]; xs <- mapM (const (takeMVar v)) [1 .. 5 :: Int]; print (sum xs)
  print (takeWhile (< 60) primes)
  print (sum [1 / fromIntegral i | i <- [1 .. 100000 :: Int]] :: Double)
